// ════════════════════════════════════════════════════════════════════════════
// script-eval.js — what the script evaluators share: the per-file budget,
// the test for "did evaluating this reveal anything", and the finding a
// deobfuscated script becomes.
//
// The evaluators (vbs-obfuscation.js for VBScript / VBA, jscript-
// obfuscation.js for JScript / JavaScript) run a script's *string
// expressions* — never the script: a fixed set of string functions, the
// script's own functions over values it builds, the code an Execute / eval
// would run read as another layer of the same script. Each returns a
// candidate:
//
//   { type: 'script-eval', lang: 'vbs' | 'js', technique, raw, offset,
//     length, deobfuscated,            // the script, every resolved string
//                                      // written as a literal, each
//                                      // Execute / eval replaced by the
//                                      // code it runs
//     layers: [{ kind, code, text, layers }],   // what Execute / eval ran
//     resolved: [string],              // the strings it built
//     stopped: null | reason }         // out of steps, time or depth
//
// `_processScriptEvalCandidate` turns a candidate into a finding only when
// evaluating revealed something the file does not say in plain text: an
// Execute / eval of a string the script built, or an indicator or a
// command / COM name that appears in what it built and nowhere in its
// source. Ordinary string building (`"Error: " & vbCrLf & msg`, a URL
// glued from a constant) reveals nothing new and is not reported.
//
// Bounds (PARSER_LIMITS.SCRIPT_EVAL_*) are per file: one budget object
// rides on the root scan's `_finderBudget` and every layer and every
// nested detector draws on it.
// ════════════════════════════════════════════════════════════════════════════

const ScriptEval = (() => {
  class BudgetError extends Error {
    constructor(reason) { super(reason); this.name = 'ScriptEvalBudget'; this.reason = reason; }
  }

  const L = (k, d) => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS[k]) || d;
  const now = () => ((typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now());

  // One budget per file. `tick(n)` charges n steps and throws a
  // BudgetError once the steps or the time are spent; the evaluator stops
  // where it is and keeps what it resolved.
  function makeBudget(overrides) {
    const o = overrides || {};
    const b = {
      steps: 0,
      maxSteps: o.maxSteps || L('SCRIPT_EVAL_STEPS', 5_000_000),
      deadline: now() + (o.ms || L('SCRIPT_EVAL_MS', 2_000)),
      maxString: o.maxString || L('SCRIPT_EVAL_MAX_STRING', 1024 * 1024),
      maxLayers: o.maxLayers || L('SCRIPT_EVAL_MAX_LAYERS', 8),
      maxOutput: o.maxOutput || L('SCRIPT_EVAL_MAX_OUTPUT', 512 * 1024),
      maxSource: o.maxSource || L('SCRIPT_EVAL_MAX_SOURCE', 1024 * 1024),
      spent: null,
      tick(n) {
        this.steps += n || 1;
        if (this.spent) throw new BudgetError(this.spent);
        if (this.steps > this.maxSteps) { this.spent = 'step budget of ' + this.maxSteps.toLocaleString() + ' spent'; throw new BudgetError(this.spent); }
        if ((this.steps & 1023) === 0 && now() > this.deadline) { this.spent = 'time budget spent'; throw new BudgetError(this.spent); }
      },
      // Work proportional to a string's length: one step per 64 characters.
      work(len) { this.tick(1 + (len >>> 6)); },
      // Run `fn` on at most `steps` more steps: the visit pass of the
      // evaluators (functions the script never called), which in a library
      // is most of the work and finds little. Running out there is not
      // running out for the file.
      capped(steps, fn) {
        const saved = this.maxSteps;
        this.maxSteps = Math.min(saved, this.steps + steps);
        try { fn(); } catch (e) {
          if (!(e instanceof BudgetError) || this.steps < this.maxSteps || this.maxSteps === saved) throw e;
        } finally {
          if (this.spent && this.steps <= saved && this.maxSteps !== saved && now() <= this.deadline) this.spent = null;
          this.maxSteps = saved;
        }
      },
      // A quarter of what is left, for a large script with little to
      // suggest it hides anything (a library, a game's table script).
      shrink() {
        this.maxSteps = Math.min(this.maxSteps, this.steps + Math.floor((this.maxSteps - this.steps) / 4));
        this.deadline = Math.min(this.deadline, now() + Math.max(0, this.deadline - now()) / 4);
      },
    };
    return b;
  }

  // Names of the things a dropper hides: shells and LOLBins, the COM
  // objects scripts download, write and run with, download cradles. One
  // that appears in what the script built and nowhere in its source is
  // what the obfuscation was for. The weak ones are also ordinary words
  // or feature tests (`curl` in a word list, a library probing for
  // `ActiveXObject`): they count in pairs, or beside a strong one or an
  // indicator.
  const KEYWORDS = /\b(?:powershell|pwsh|cmd\.exe|cmd\s+\/[ck]\b|wscript\.shell|shell\.application|wscript\.exe|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|wmic|winmgmts|win32_process|msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest|adodb\.stream|scripting\.filesystemobject|urldownloadtofile|downloadstring|downloadfile|invoke-expression|invoke-webrequest|frombase64string|new-object|start-process|iex|curl|wget|regwrite|shellexecute|activexobject|child_process)\b/gi; /* safeRegex: builtin */
  const WEAK = new Set(['iex', 'curl', 'wget', 'new-object', 'start-process', 'regwrite', 'activexobject', 'cscript', 'shellexecute']);

  function keywordsIn(s) {
    const out = new Set();
    if (!s) return out;
    KEYWORDS.lastIndex = 0;
    let m, n = 0;
    while ((m = KEYWORDS.exec(s)) !== null && n++ < 4096) out.add(m[0].toLowerCase().replace(/\s+/g, ' '));
    return out;
  }

  // The part of an indicator that names it: a URL's host, else the value.
  function iocCore(v) {
    const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:\s]+)/i.exec(v) || /^\\\\([^\\/\s]+)/.exec(v);
    return (m ? m[1] : v).toLowerCase();
  }

  // Mostly printable text (tab, line breaks and anything from space up,
  // bar DEL and the C1 controls).
  function isText(s) {
    const n = Math.min(s.length, 4096);
    if (!n) return false;
    let bad = 0;
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || (c >= 127 && c < 160) || c === 0xFFFD) bad++;
    }
    return bad <= n * 0.05;
  }

  // Strong keywords, or two weak ones.
  function telling(kws) {
    let weak = 0;
    for (const k of kws) { if (!WEAK.has(k)) return true; weak++; }
    return weak >= 2;
  }

  // A script over this size gets a quarter of the budget (see shrink).
  const LARGE = 64 * 1024;
  // Steps the visit pass may take.
  const VISIT_STEPS = 1_000_000;

  return { BudgetError, makeBudget, keywordsIn, iocCore, isText, telling, now, LARGE, VISIT_STEPS };
})();

Object.assign(EncodedContentDetector.prototype, {

  // The file's evaluator budget: one per root scan, shared by its layers
  // and by the detectors scanning what they decode.
  _scriptEvalBudget() {
    const fb = this._finderBudget;
    if (fb) {
      if (!fb.scriptEval) fb.scriptEval = ScriptEval.makeBudget();
      return fb.scriptEval;
    }
    if (!this._ownScriptEvalBudget) this._ownScriptEvalBudget = ScriptEval.makeBudget();
    return this._ownScriptEvalBudget;
  },

  // What evaluating revealed that the source does not say: indicators
  // whose host / value is not in the source, keywords that are not.
  //
  // `cand.resolved` holds strings (new against the whole source) and
  // `{ v, lits }` entries (a string an expression of literals and functions
  // built: new against those literals).
  _scriptEvalNovelty(cand, sourceText) {
    const src = String(sourceText || '').toLowerCase();
    const srcKw = ScriptEval.keywordsIn(src);
    const texts = [];
    const keywords = new Set();
    const iocs = [];
    const seenIoc = new Set();
    let budget = 262144;
    for (const r of (cand.resolved || [])) {
      const v = typeof r === 'string' ? r : (r && typeof r.v === 'string' ? r.v : '');
      if (!v || budget <= 0) continue;
      // Built binary data (a cabinet, an icon) holds any three letters
      // by chance: only text is read for words and indicators.
      if (!ScriptEval.isText(v)) continue;
      const low = v.toLowerCase();
      if (src.includes(low)) continue;
      const hay = (typeof r === 'string') ? src : r.lits.join('\n').toLowerCase();
      const kwHere = (typeof r === 'string') ? srcKw : ScriptEval.keywordsIn(hay);
      let novel = false;
      for (const k of ScriptEval.keywordsIn(low)) if (!kwHere.has(k)) { keywords.add(k); novel = true; }
      const chunk = v.length > budget ? v.slice(0, budget) : v;
      budget -= chunk.length;
      for (const i of (this._extractIOCsFromDecoded(new TextEncoder().encode(chunk)) || [])) {
        if (!i || !i.url || hasUnresolvedSentinel(i.url)) continue;
        // A path glued from a folder variable and a name is what scripts
        // do; a path only counts when literals and functions alone hid it.
        if (typeof r === 'string' && i.type !== IOC.URL && i.type !== IOC.IP && i.type !== IOC.UNC_PATH && i.type !== IOC.EMAIL) continue;
        if (hay.includes(ScriptEval.iocCore(i.url)) || src.includes(i.url.toLowerCase())) continue;
        novel = true;
        if (!seenIoc.has(i.type + '\u0000' + i.url)) { seenIoc.add(i.type + '\u0000' + i.url); iocs.push(i); }
      }
      if (novel || typeof r !== 'string') texts.push(v);
    }
    return { keywords: Array.from(keywords), iocs, text: texts.join('\n') };
  },

  // Severity of a deobfuscated payload's text, as `_processCommandObfuscation`
  // scores a resolved command.
  _scriptEvalSeverity(text, iocs, layered) {
    let severity = (typeof this._cmdDangerSeverity === 'function') ? this._cmdDangerSeverity(text) : 'medium';
    if (iocs.length && severity !== 'critical') severity = 'high';
    if (layered && severity === 'medium' && ScriptEval.keywordsIn(text).size) severity = 'high';
    return severity;
  },

  // One finding per evaluated script, its Execute / eval layers under it.
  async _processScriptEvalCandidate(cand, sourceText) {
    if (!cand || typeof cand.deobfuscated !== 'string') return null;
    const nov = this._scriptEvalNovelty(cand, sourceText);
    const built = (cand.layers || []).filter(l => l && l.built).length;
    // A script that reads its property names out of a string table
    // (`window[_0x1a(0x3)]`) is obfuscated even when nothing it hides is
    // dangerous: its readable text is kept, at `info`, which no verdict
    // counts.
    //
    // An Execute / eval of a string the script built is not news on its
    // own (game and installer scripts generate their event handlers that
    // way): its code is, when it says something the source does not.
    const revealed = nov.iocs.length > 0 || ScriptEval.telling(nov.keywords);
    const tableOnly = !revealed && (cand.computedKeys || 0) >= 5;
    if (!revealed && !tableOnly) return null;
    const isVbs = cand.lang === 'vbs';
    const langName = isVbs ? 'VBScript' : 'JScript';
    const cls = { type: langName, ext: isVbs ? '.vbs' : '.js' };
    const max = this._scriptEvalBudget().maxOutput;
    const clip = (s) => (s.length > max ? s.slice(0, max) + '\n' + (isVbs ? "'" : '//') + ' … [truncated]' : s);
    const text = clip(cand.deobfuscated);
    const bytesOf = (s) => new TextEncoder().encode(s);

    const layerFinding = (l, depth) => {
      const t = clip(l.text || l.code || '');
      const b = bytesOf(t);
      const iocs = (this._extractIOCsFromDecoded(b) || []).filter(i => i && i.url && !hasUnresolvedSentinel(i.url));
      const kids = depth < 12 ? (l.layers || []).map(c => layerFinding(c, depth + 1)).filter(Boolean) : [];
      // A layer is rated by what it says: nothing telling, `info`.
      let severity = (iocs.length || ScriptEval.telling(ScriptEval.keywordsIn(t))) ? this._scriptEvalSeverity(t, iocs, true) : 'info';
      severity = EncodedContentDetector._propagateInnerFindings(severity, iocs, kids);
      return {
        type: 'encoded-content',
        findingKind: 'technique',
        severity,
        encoding: langName + ' ' + l.kind,
        technique: langName + ' ' + l.kind,
        offset: cand.offset,
        length: cand.length,
        decodedSize: t.length,
        decodedBytes: b,
        chain: [langName + ' ' + l.kind, langName],
        classification: cls,
        entropy: this._shannonEntropyBytes(b),
        iocs,
        innerFindings: kids,
        autoDecoded: true,
        canLoad: true,
        ext: cls.ext,
        snippet: (cand.raw || '').substring(0, 120),
        _deobfuscatedText: t,
        _scriptEval: cand.lang,
      };
    };
    const layers = (cand.layers || []).map(l => layerFinding(l, 0)).filter(Boolean);

    // What the script built may itself be encoded (a `powershell -enc`
    // command line, a Base64 blob it decodes later): the other decoders
    // read the strings that are not already in the file.
    let nested = [];
    if (nov.text && nov.text.length >= 16 && !this._scriptEvalNested) {
      try {
        const det = new EncodedContentDetector({
          maxRecursionDepth: Math.max(1, this.maxRecursionDepth - 1),
          maxCandidatesPerType: this.maxCandidatesPerType,
          aggressive: this._aggressive,
          bruteforce: this._bruteforce,
          _finderBudget: this._finderBudget,
        });
        det._scriptEvalNested = true;
        nested = await det.scan(nov.text, bytesOf(nov.text), { fileType: '' });
        nested = (nested || []).filter(f => f && f.encoding !== 'finder-budget' && !f._detectionOnly);
        for (const f of nested) this._prependChainRecursive(f, [langName + ' deobfuscation']);
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        nested = [];
      }
    }

    const bytes = bytesOf(text);
    const iocs = nov.iocs.slice();
    let severity = tableOnly ? 'info' : this._scriptEvalSeverity(nov.text, iocs, built > 0);
    const inner = layers.concat(nested);
    severity = EncodedContentDetector._propagateInnerFindings(severity, iocs, inner);
    const technique = langName + ' deobfuscation';
    return {
      type: 'encoded-content',
      findingKind: 'technique',
      severity,
      encoding: technique,
      technique,
      offset: cand.offset,
      length: cand.length,
      decodedSize: text.length,
      decodedBytes: bytes,
      chain: [technique, langName],
      classification: cls,
      entropy: this._shannonEntropyBytes(bytes),
      hint: cand.stopped ? 'Evaluation stopped early (' + cand.stopped + '): what was resolved before it is shown' : undefined,
      iocs,
      innerFindings: inner,
      autoDecoded: true,
      canLoad: true,
      ext: cls.ext,
      snippet: (cand.raw || '').substring(0, 120),
      _deobfuscatedText: text,
      _obfuscatedText: cand.raw,
      _scriptEval: cand.lang,
    };
  },
});
