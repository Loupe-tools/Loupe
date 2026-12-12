'use strict';
// ════════════════════════════════════════════════════════════════════════════
// scratch-recipe.js — the scratchpad's recipe engine, pure.
//
// A recipe is a piece of text or bytes and the steps applied to it:
//
//   { input: value, steps: [step], seq }
//   step = { id, op, params, enabled,
//            scope: null | { start, end, text, mode: 'replace' | 'extract' },
//            edit:  null | { splices: [{ at, del, ins, pre }] } }
//
// `op` names an operation of src/scratch-ops.js. A step with a `scope`
// works on part of its input: the characters [start, end) that read
// `text` when the step was made. 'replace' puts the result back in their
// place (a selection decoded in place); 'extract' keeps only the result.
// If the input has changed so that those characters are elsewhere, the
// nearest place that reads `text` is used; if none does, the step fails.
//
// An `edit` is the analyst's hand edit of the step's output: splices
// applied, in order, to the text the operation produced. Each one keeps
// the text it replaced (`del`) and up to 24 characters before it (`pre`)
// so that it finds its place again when an earlier step changes; when it
// cannot, the step fails and says so. Undo drops the last splice.
//
// `run(recipe, prev, opts)` runs the steps in order and returns one
// result per step:
//
//   { status: 'ok' | 'disabled' | 'error' | 'waiting',
//     value, error, needs, param, note, info, ms, sig, inRef }
//
// A disabled step passes its input on. A failed step stops the chain:
// the steps after it are 'waiting'. A step that lacks a parameter it
// cannot run without (`ScratchOps.need`) is an error with `needs: true`
// and `param`, the empty parameter's key: it stops the chain the same
// way, and the view shows it as unfinished rather than failed. Results of `prev` (the last run) are
// reused while a step and its input are unchanged, so changing step 5
// re-runs steps 5 onwards only.
//
// `auto(value, ctx)` runs Loupe's own decoders on a value and returns the
// layers they found as ordinary steps (see there). `hints(value)` says
// which operations would make the value read better.
//
// `history()`, `record`, `undo`, `redo`: the recipe's undo history (see
// "History" below). It holds the steps as they were before each change,
// never the text typed into the input.
//
// No DOM. Needs constants.js and scratch-ops.js.
// ════════════════════════════════════════════════════════════════════════════

const ScratchRecipe = (() => {
  const O = () => ScratchOps;
  const LIMIT = () => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_MAX_BYTES) || 32 * 1024 * 1024;
  const MAX_STEPS = () => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_MAX_STEPS) || 100;
  const AUTO_BYTES = () => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_AUTO_BYTES) || 4 * 1024 * 1024;
  const MAX_SPLICES = 500;
  const PRE = 24;

  // ── Building a recipe ─────────────────────────────────────────────────

  function create(input) {
    return { input: input || O().text(''), steps: [], seq: 1 };
  }

  function makeStep(recipe, op, params, extra) {
    const def = O().BY_ID.get(op);
    if (!def) throw new Error('Unknown operation: ' + op);
    const st = {
      id: recipe.seq++,
      op,
      params: O().defaults(def, params),
      enabled: true,
      scope: null,
      edit: null,
    };
    return Object.assign(st, extra || {});
  }

  // Insert a step at `index` (the end when omitted). Returns it.
  function addStep(recipe, op, params, index, extra) {
    if (recipe.steps.length >= MAX_STEPS()) throw new Error('A recipe holds at most ' + MAX_STEPS() + ' steps.');
    const st = makeStep(recipe, op, params, extra);
    const at = index == null ? recipe.steps.length : Math.max(0, Math.min(recipe.steps.length, index));
    recipe.steps.splice(at, 0, st);
    return st;
  }

  // Why `op` cannot be added to `recipe`, or null when it can.
  function addError(recipe, op) {
    if (!O().BY_ID.get(op)) return 'Unknown operation: ' + op;
    if (recipe.steps.length >= MAX_STEPS()) return 'A recipe holds at most ' + MAX_STEPS() + ' steps.';
    return null;
  }

  function indexOf(recipe, id) {
    return recipe.steps.findIndex(s => s.id === id);
  }

  function removeStep(recipe, id) {
    const i = indexOf(recipe, id);
    if (i >= 0) recipe.steps.splice(i, 1);
    return i;
  }

  // Move a step `delta` places; returns its new index.
  function moveStep(recipe, id, delta) {
    const i = indexOf(recipe, id);
    if (i < 0) return -1;
    const j = Math.max(0, Math.min(recipe.steps.length - 1, i + delta));
    if (j === i) return i;
    const [st] = recipe.steps.splice(i, 1);
    recipe.steps.splice(j, 0, st);
    return j;
  }

  // ── Hand edits ────────────────────────────────────────────────────────

  // The one splice that turns `before` into `after`.
  function diff(before, after) {
    const a = String(before), b = String(after);
    if (a === b) return null;
    let p = 0;
    const max = Math.min(a.length, b.length);
    while (p < max && a.charCodeAt(p) === b.charCodeAt(p)) p++;
    let q = 0;
    while (q < max - p && a.charCodeAt(a.length - 1 - q) === b.charCodeAt(b.length - 1 - q)) q++;
    return { at: p, del: a.slice(p, a.length - q), ins: b.slice(p, b.length - q), pre: a.slice(Math.max(0, p - PRE), p) };
  }

  // Record that the analyst changed `step`'s output from `before` to
  // `after`. Returns true when something changed.
  function recordEdit(step, before, after) {
    const d = diff(before, after);
    if (!d) return false;
    if (!step.edit) step.edit = { splices: [] };
    const sp = step.edit.splices;
    // Typing on: the new splice starts where the last one's insertion
    // ended and removes nothing of the text before it. One splice.
    if (joins(step, d)) {
      sp[sp.length - 1].ins += d.ins;
    } else {
      sp.push(d);
      if (sp.length > MAX_SPLICES) sp.shift();
    }
    return true;
  }

  function undoEdit(step) {
    if (!step.edit || !step.edit.splices.length) return false;
    step.edit.splices.pop();
    if (!step.edit.splices.length) step.edit = null;
    return true;
  }

  // Would recording the change `before` -> `after` on `step` join its
  // last splice (typing on) rather than add a new one?
  function editJoins(step, before, after) {
    const d = diff(before, after);
    return !!d && joins(step, d);
  }

  function joins(step, d) {
    const sp = step.edit && step.edit.splices;
    const last = sp && sp[sp.length - 1];
    return !!last && !d.del && d.at === last.at + last.ins.length && d.ins.length < 200 && last.ins.length < 4000;
  }

  // Where `needle` is in `hay`, nearest to `near`, or -1.
  function nearest(hay, needle, near) {
    if (!needle) return Math.max(0, Math.min(hay.length, near));
    let best = -1, bestD = Infinity, i = -1, n = 0;
    while ((i = hay.indexOf(needle, i + 1)) >= 0 && n++ < 10000) {
      const d = Math.abs(i - near);
      if (d < bestD) { best = i; bestD = d; }
      if (i > near) break;
    }
    return best;
  }

  const clip = (s, n) => {
    const t = String(s).replace(/\s+/g, ' ');
    return t.length > n ? t.slice(0, n - 1) + '\u2026' : t;
  };

  function applyEdits(text, splices) {
    let t = text;
    for (const sp of splices) {
      let at = sp.at;
      const fits = (x) => t.substr(x, sp.del.length) === sp.del && t.slice(Math.max(0, x - sp.pre.length), x) === sp.pre;
      if (!(at <= t.length && fits(at))) {
        // Its text and what came before it; else its text alone; else
        // (an insertion) the last few characters before it.
        let found = -1;
        if (sp.pre || sp.del) {
          const f1 = nearest(t, sp.pre + sp.del, at - sp.pre.length);
          if (f1 >= 0) found = f1 + sp.pre.length;
          else if (sp.del) {
            const f2 = nearest(t, sp.del, at);
            if (f2 >= 0) found = f2;
          } else {
            const tail = sp.pre.slice(-8);
            const f3 = nearest(t, tail, at - tail.length);
            if (f3 >= 0) found = f3 + tail.length;
          }
        }
        if (found >= 0) at = found;
        else if (!sp.pre && !sp.del) at = Math.min(at, t.length);
        else {
          const what = sp.del ? '"' + clip(sp.del, 40) + '"' : 'the place after "' + clip(sp.pre, 30) + '"';
          O().fail('Your hand edit no longer fits: ' + what + ' is not in this output any more. Undo the edit, or make it again.');
        }
      }
      t = t.slice(0, at) + sp.ins + t.slice(at + sp.del.length);
    }
    return t;
  }

  // ── Running ───────────────────────────────────────────────────────────

  function sig(step) {
    return JSON.stringify([step.op, step.params, step.enabled, step.scope, step.edit]);
  }

  function sameValue(a, b) {
    if (!a || !b) return false;
    const ab = O().isBytes(a), bb = O().isBytes(b);
    if (ab !== bb) return false;
    if (!ab) return a.text === b.text && !!a.latin1 === !!b.latin1;
    if (a.bytes.length !== b.bytes.length) return false;
    for (let i = 0; i < a.bytes.length; i++) if (a.bytes[i] !== b.bytes[i]) return false;
    return true;
  }

  // Where a step's scope is in `full` now: [start, end), or a failure.
  function locate(scope, full) {
    const len = scope.end - scope.start;
    if (full.substr(scope.start, len) === scope.text) return scope.start;
    const at = nearest(full, scope.text, scope.start);
    if (at < 0) O().fail('The selected text ("' + clip(scope.text, 40) + '") is no longer in this step\'s input.');
    return at;
  }

  // One step on one value. Throws on failure.
  async function runStep(step, input, ctx) {
    const ops = O();
    const def = ops.BY_ID.get(step.op);
    if (!def) ops.fail('Unknown operation "' + step.op + '".');
    const params = ops.defaults(def, step.params);
    let target = input;
    let full = null, start = 0, end = 0;
    if (step.scope) {
      full = ops.asText(input);
      start = locate(step.scope, full);
      end = start + step.scope.text.length;
      target = ops.text(full.slice(start, end), ops.readsAsLatin1(input) ? { latin1: true } : null);
    }
    const arg = def.input === 'text' ? ops.asText(target) : def.input === 'bytes' ? ops.asBytes(target) : target;
    const r = await def.run(arg, params, ctx || {});
    let out;
    if (typeof r === 'string') out = ops.text(r);
    else if (r instanceof Uint8Array) out = ops.bytes(r);
    else if (r && (typeof r.text === 'string' || r.bytes instanceof Uint8Array)) out = r;
    else ops.fail('The operation gave nothing back.');
    // Text made from bytes read one by one stays bytes-faithful.
    if (!ops.isBytes(out) && !out.latin1 && def.input === 'text' && ops.readsAsLatin1(target) && !/[^\x00-\xFF]/.test(out.text)) out.latin1 = true;
    if (step.scope && step.scope.mode !== 'extract') {
      const v = ops.view(out);
      if (v.kind !== 'text') {
        ops.fail('The selection decodes to ' + ops.sizeOf(out) + ' bytes of binary data, which cannot go back into the text. Use "Keep selection only", then decode.');
      }
      const ins = v.text;
      out = Object.assign(ops.text(full.slice(0, start) + ins + full.slice(end)), out.note ? { note: out.note } : null, out.info ? { info: out.info } : null);
    }
    if (step.edit && step.edit.splices.length) {
      const base = ops.asText(out);
      out = Object.assign(ops.text(applyEdits(base, step.edit.splices), out.latin1 || ops.readsAsLatin1(out) ? { latin1: true } : null),
        out.note ? { note: out.note } : null, out.info ? { info: out.info } : null);
    }
    if (ops.sizeOf(out) > LIMIT()) {
      ops.fail('The result is ' + Math.round(ops.sizeOf(out) / 1048576) + ' MB, over the scratchpad\'s ' + Math.round(LIMIT() / 1048576) + ' MB limit.');
    }
    return out;
  }

  const now = () => (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();

  // A last result that a run keeps as it is: the same step on the same
  // input (a waiting step is always looked at again).
  function reusable(old, s, value) {
    return !!old && old.sig === s && old.inRef === value && old.status !== 'waiting';
  }

  // The first step whose result in `prev` the next run of `recipe` cannot
  // keep as it is (the step, its input or a step before it changed, or it
  // has none), or the number of steps. From there on each step is run
  // again, or waits again for a step before it that failed, until the
  // run reaches it: what `prev` holds for it is not its result.
  function firstToRun(recipe, prev) {
    let value = recipe.input;
    let blocked = -1;
    for (let i = 0; i < recipe.steps.length; i++) {
      const old = prev && prev[i];
      if (blocked >= 0) {
        if (old && old.status === 'waiting' && old.waitingFor === blocked) continue;
        return i;
      }
      if (!reusable(old, sig(recipe.steps[i]), value)) return i;
      if (old.status === 'error') blocked = i;
      else value = old.value;
    }
    return recipe.steps.length;
  }

  // Run the recipe. `prev` is the last run's results (reused where the
  // step and its input are unchanged). `opts.ctx` goes to the operations
  // (Auto's scanner); `opts.isCancelled()` stops the run between steps;
  // `opts.onStep(i, result)` is told of each result; `opts.yieldMs`
  // hands the event loop back after a step that took longer than that.
  async function run(recipe, prev, opts) {
    const o = opts || {};
    const results = [];
    let value = recipe.input;
    let blocked = -1;
    let sliceStart = now();
    for (let i = 0; i < recipe.steps.length; i++) {
      const step = recipe.steps[i];
      const s = sig(step);
      const old = prev && prev[i];
      let res;
      if (blocked >= 0) {
        res = { status: 'waiting', waitingFor: blocked, sig: s, inRef: value };
      } else if (reusable(old, s, value)) {
        res = old;
      } else if (!step.enabled) {
        res = { status: 'disabled', value, sig: s, inRef: value, ms: 0 };
      } else {
        if (o.isCancelled && o.isCancelled()) return null;
        const t0 = now();
        try {
          let out = await runStep(step, value, o.ctx);
          // An unchanged result keeps its identity, so the steps after it
          // are not run again.
          if (old && old.status === 'ok' && sameValue(old.value, out) && !out.note === !old.value.note) out = old.value;
          res = { status: 'ok', value: out, sig: s, inRef: value, ms: Math.round(now() - t0) };
        } catch (e) {
          if (e && e.name === 'AbortError') throw e;
          const own = e instanceof O().OpError;
          const msg = own ? e.message : ('This step failed: ' + ((e && e.message) || String(e)));
          res = { status: 'error', error: msg, sig: s, inRef: value, ms: Math.round(now() - t0) };
          if (own && e.needs === true) {
            res.needs = true;
            res.param = typeof e.param === 'string' ? e.param : null;
          }
        }
      }
      results.push(res);
      if (res.status === 'error' && blocked < 0) blocked = i;
      if (res.status === 'ok' || res.status === 'disabled') value = res.value;
      if (o.onStep) o.onStep(i, res);
      if (o.yieldMs != null && now() - sliceStart > o.yieldMs) {
        await new Promise(r => setTimeout(r, 0));
        if (o.isCancelled && o.isCancelled()) return null;
        sliceStart = now();
      }
    }
    return results;
  }

  // The value a step's output is (the input for index -1), or null when
  // that step has no output.
  function valueAt(recipe, results, index) {
    if (index < 0) return recipe.input;
    const r = results && results[index];
    return r && (r.status === 'ok' || r.status === 'disabled') ? r.value : null;
  }

  // ── Auto: Loupe's decoders, laid down as steps ────────────────────────
  //
  // The decoders run on the value (`ctx.scan`, or the detector in this
  // thread). Several encoded or obfuscated spans side by side become one
  // "decode every span in place" step. A single encoded span becomes its
  // layers, outermost first: the span is taken out of the text and each
  // layer is an ordinary step (From Base64, Text from UTF-16, Decompress,
  // XOR with the key Loupe found, …). Each step is run as it is laid down
  // and its output compared with what the decoder found; a layer no step
  // reproduces is kept as a "Fixed result" step holding the decoder's
  // output. Returns { steps: [{ op, params, scope? }], message }.

  const ENCODING_OPS = {
    'Base64': ['from-base64', { ignore: true }],
    'Base32': ['from-base32', { ignore: true }],
    'Hex': ['from-hex', { ignore: true }],
    'Hex (escaped)': ['from-hex', { ignore: true }],
    'Hex (PS byte array)': ['from-hex', { ignore: true }],
    'Hex (space-delimited)': ['from-hex', { ignore: true }],
    'URL Encoding': ['url-decode', {}],
    'HTML Entities': ['html-entities', {}],
    'Unicode Escape': ['unescape', {}],
    'Octal Escape': ['unescape', {}],
    'JS Hex Escape': ['unescape', {}],
    'Char Array': ['char-codes', { quote: '', fold: false }],
    'ROT13': ['rot', { kind: 'rot13' }],
    'Reversed': ['reverse', { by: 'chars' }],
  };

  function expectedBytes(f) {
    if (typeof f._deobfuscatedText === 'string' && f._deobfuscatedText) return O().asBytes(O().text(f._deobfuscatedText));
    return f.decodedBytes instanceof Uint8Array ? f.decodedBytes : null;
  }

  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  // The child to follow from finding `f`: the one whose own subtree goes
  // deepest into readable layers, worst severity first. (A script an
  // evaluator resolved is not followed further: `auto` stops there.)
  const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  function depthOf(f, d) {
    if (!f || d > 12) return 0;
    let best = expectedBytes(f) ? 1 : 0;
    for (const c of (f.innerFindings || [])) best = Math.max(best, 1 + depthOf(c, d + 1));
    return best;
  }
  function nextLayer(f) {
    const kids = (f.innerFindings || []).filter(c => c && expectedBytes(c) && c.encoding !== 'finder-budget');
    if (!kids.length) return null;
    kids.sort((a, b) => (depthOf(b, 0) - depthOf(a, 0)) || ((SEV[b.severity] || 0) - (SEV[a.severity] || 0)));
    return kids[0];
  }

  // A script one of the evaluators resolved: its own step.
  const EVAL_STEPS = { vbs: ['deob-vbs', 'VBScript'], js: ['deob-js', 'JScript'], ps: ['deob-ps', 'PowerShell'], cmd: ['deob-cmd', 'cmd.exe'] };

  async function auto(value, ctx) {
    const ops = O();
    const s = ops.asText(value);
    if (!s.trim()) return { steps: [], message: 'There is no text to decode.' };
    if (s.length > AUTO_BYTES()) {
      return { steps: [], message: 'The text is larger than the ' + Math.round(AUTO_BYTES() / 1048576) + ' MB Auto reads; take a slice first.' };
    }
    const findings = await ops.scanText(s, ctx);
    const eligible = (findings || []).filter(f => f && f.encoding !== 'finder-budget' && !f._detectionOnly
      && typeof f.offset === 'number' && f.length > 0 && f.offset + f.length <= s.length && expectedBytes(f));
    if (!eligible.length) return { steps: [], message: 'Loupe\'s decoders found nothing more to decode here.' };
    // A script one of the evaluators resolved (VBScript, JScript,
    // PowerShell, cmd.exe): its own step, which rewrites the script with
    // what it resolved and puts in the code each Execute / eval /
    // Invoke-Expression runs. What is still encoded in the result is for
    // the next Auto.
    const evald = eligible.find(f => EVAL_STEPS[f._scriptEval]);
    if (evald) {
      const [op, name] = EVAL_STEPS[evald._scriptEval];
      return {
        steps: [{ op, params: {} }],
        message: name + ' resolved by Loupe\'s evaluator; run Auto again on the result to go further.',
      };
    }
    // Findings that overlap are readings of one span.
    const sorted = eligible.slice().sort((x, y) => x.offset - y.offset);
    const groups = [];
    for (const f of sorted) {
      const g = groups[groups.length - 1];
      if (g && f.offset < g.end) { g.items.push(f); g.end = Math.max(g.end, f.offset + f.length); }
      else groups.push({ items: [f], end: f.offset + f.length });
    }
    const layered = (f) => f.findingKind !== 'technique' && (ENCODING_OPS[f.encoding] || (f.innerFindings || []).length);
    const pick = groups.length === 1 ? groups[0].items.filter(layered).sort((x, y) => depthOf(y, 0) - depthOf(x, 0))[0] : null;
    if (!pick) {
      return {
        steps: [{ op: 'loupe-inplace', params: {} }],
        message: groups.length + ' encoded or obfuscated span' + (groups.length === 1 ? '' : 's') + ' found; each is decoded in its place. Run Auto again on the result to go further.',
      };
    }
    // One span: follow its layers.
    const steps = [];
    let cur = value;
    let f = pick;
    let first = true;
    // A layer matches when the step gives Loupe's bytes, or Loupe's text
    // in quotes (a step that writes character codes as a literal).
    const matches = (out, expect) => {
      if (sameBytes(ops.asBytes(out), expect)) return true;
      const t = ops.asText(out);
      return t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0]
        && sameBytes(ops.asBytes(ops.text(t.slice(1, -1))), expect);
    };
    const push = async (step, expect) => {
      const out = await runStep(Object.assign({ enabled: true, edit: null, scope: null }, step), cur);
      if (expect && !matches(out, expect)) return false;
      steps.push(step);
      cur = out;
      return true;
    };
    for (let depth = 0; f && depth < 12; depth++) {
      const expect = expectedBytes(f);
      const curText = ops.asText(cur);
      let scope = null;
      const synthetic = /^(?:gzip|deflate|deflate-raw|zlib|decompressed)$/i.test(f.encoding || '') || /^XOR \(key /.test(f.encoding || '');
      if (!synthetic && first) {
        const whole = curText.slice(0, f.offset).trim() === '' && curText.slice(f.offset + f.length).trim() === '';
        if (!whole) scope = { start: f.offset, end: f.offset + f.length, text: curText.slice(f.offset, f.offset + f.length), mode: 'extract' };
      } else if (!synthetic && !(f.offset === 0 && f.length >= curText.length - 1)) {
        if (curText.substr(f.offset, f.length).length === f.length) {
          scope = { start: f.offset, end: f.offset + f.length, text: curText.slice(f.offset, f.offset + f.length), mode: 'extract' };
        }
      }
      let ok = false;
      // A script an evaluator resolved, inside the span (a decompressed
      // JScript): its evaluator's step, and Auto stops there. What it ran
      // or started (an eval's code, a command line and its PowerShell) is
      // written into its result, which holds what the script revealed;
      // the layers under it are each a part of that, and the deepest is
      // often the least of it (the command a dropper starts, not the URL
      // it fetches). The next Auto goes on from the result.
      const evalStep = f._scriptEval && EVAL_STEPS[f._scriptEval];
      try {
        if (evalStep) {
          ok = await push({ op: evalStep[0], params: {}, scope }, expect);
        } else if (/^(?:gzip|deflate|deflate-raw|zlib|decompressed)$/i.test(f.encoding || '')) {
          ok = await push({ op: 'inflate', params: ops.defaults(ops.BY_ID.get('inflate'), { format: 'auto' }) }, expect);
        } else if (/^XOR \(key 0x([0-9a-fA-F]+)\)$/.test(f.encoding || '')) {
          const key = /0x([0-9a-fA-F]+)/.exec(f.encoding)[1];
          ok = await push({ op: 'xor', params: ops.defaults(ops.BY_ID.get('xor'), { key, keyFormat: 'hex' }) }, expect);
        } else if (ENCODING_OPS[f.encoding]) {
          const [op, p] = ENCODING_OPS[f.encoding];
          ok = await push({ op, params: ops.defaults(ops.BY_ID.get(op), p), scope }, expect);
          if (!ok && op === 'char-codes') ok = await push({ op, params: ops.defaults(ops.BY_ID.get(op), {}), scope }, expect);
        }
      } catch (e) {
        if (e && e.name === 'AbortError') throw e;
        ok = false;
      }
      if (!ok) {
        const b = expect;
        const t = ops._utf8Strict(b);
        const label = 'Loupe: ' + (f.encoding || 'decoded layer');
        const params = t != null ? { label, text: t, b64: '' } : { label, text: '', b64: ops._base64Encode(b, false) };
        await push({ op: 'fixed', params: ops.defaults(ops.BY_ID.get('fixed'), params), scope: null });
      }
      first = false;
      if (evalStep) {
        return { steps, message: steps.length + ' layer' + (steps.length === 1 ? '' : 's') + ' laid down as steps, the last ' + evalStep[1] + ' resolved by Loupe\'s evaluator; run Auto again on the result to go further.' };
      }
      const next = nextLayer(f);
      // Loupe reads decoded UTF-16 bytes as text; so does the recipe.
      if (ops.isBytes(cur) && ops.looksUtf16(cur.bytes)) {
        await push({ op: 'from-utf16', params: ops.defaults(ops.BY_ID.get('from-utf16'), { order: 'le' }) }, null);
      }
      f = next;
    }
    return { steps, message: steps.length + ' layer' + (steps.length === 1 ? '' : 's') + ' laid down as steps.' };
  }

  // ── Hints: what would make this read better ───────────────────────────

  function hints(value, max) {
    const ops = O();
    const out = [];
    const add = (op, params, why, label) => {
      if (out.some(h => h.op === op && JSON.stringify(h.params) === JSON.stringify(params || {}))) return;
      out.push({ op, params: params || {}, why, label: label || ops.BY_ID.get(op).label });
    };
    if (!value) return out;
    if (ops.isBytes(value) && ops.view(value).kind !== 'text') {
      const b = value.bytes;
      if (b[0] === 0x1F && b[1] === 0x8B) add('inflate', { format: 'gzip' }, 'gzip data (starts 1F 8B)');
      else if (b.length > 2 && (b[0] & 0x0F) === 8 && ((b[0] << 8) | b[1]) % 31 === 0) add('inflate', { format: 'zlib' }, 'zlib data (starts ' + ops._hexEncode(b.subarray(0, 2), 'spaced').toUpperCase() + ')');
      if (ops.looksUtf16(b)) add('from-utf16', { order: (b[0] === 0 ? 'be' : 'le') }, 'UTF-16 text (every other byte is zero)');
      if (b[0] === 0x4D && b[1] === 0x5A) add('open', {}, 'a Windows program (starts MZ): open it in the analyser', 'Open as a file');
      else if (b[0] === 0x50 && b[1] === 0x4B) add('open', {}, 'a ZIP archive (starts PK): open it in the analyser', 'Open as a file');
      else if (b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) add('open', {}, 'a PDF: open it in the analyser', 'Open as a file');
      else if (b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46) add('open', {}, 'a Linux program (ELF): open it in the analyser', 'Open as a file');
      if (!out.length && b.length >= 16) {
        const sample = b.subarray(0, 4096);
        const c = ops._xorCandidates(sample, 1)[0];
        const after = c ? ops.textScore(ops._xorBytes(sample, c.key)) : 0;
        if (c && after > 0.95 && after > ops.textScore(sample) + 0.04) add('xor', { key: ops._keyHex(c.key), keyFormat: 'hex' }, 'XOR with 0x' + ops._keyHex(c.key) + ' reads as text: "' + ops._preview(ops._xorBytes(b.subarray(0, 40), c.key), 32) + '"');
        else add('xor-brute', { maxLen: '4' }, 'binary that is not a known format: try XOR keys');
      }
      if (!out.length) add('text-from-bytes', { charset: 'latin1' }, 'bytes that are not UTF-8: read one character per byte');
      return out.slice(0, max || 6);
    }
    const s = ops.asText(value);
    const sample = s.length > 65536 ? s.slice(0, 65536) : s;
    const t = sample.trim();
    const count = (re) => { let n = 0; re.lastIndex = 0; while (re.exec(sample) && ++n < 1000); return n; };
    if (t.length >= 12 && /^[A-Za-z0-9+/=_\-\s]+$/.test(t) && /[A-Za-z]/.test(t) && /[0-9+/=]/.test(t)) {
      try {
        const b = ops._base64Decode(t.slice(0, 8192), 'auto', true).bytes;
        if (ops.looksUtf16(b)) add('from-ps-encoded', {}, 'Base64 of UTF-16LE text: a PowerShell encoded command');
        else if ((b[0] === 0x1F && b[1] === 0x8B) || ((b[0] & 0x0F) === 8 && ((b[0] << 8) | b[1]) % 31 === 0)) add('ps-compressed', {}, 'Base64 of compressed data (' + (b[0] === 0x1F ? 'gzip' : 'zlib') + ')');
        else if (b[0] === 0x4D && b[1] === 0x5A) add('from-base64', {}, 'Base64 of a Windows program (MZ)');
        else add('from-base64', {}, ops.textScore(b) > 0.9 ? 'Base64 that decodes to text: "' + ops._preview(b, 32) + '"' : 'Base64 (' + t.length + ' characters)');
      } catch (_) { /* not Base64 after all */ }
    }
    if (t.length >= 8 && /^(?:[0-9a-fA-F\s,:;\-]|0x|\\x|%)+$/.test(t.slice(0, 4096)) && (t.match(/[0-9a-fA-F]/g) || []).length >= 8) {
      try { const b = ops._hexDecode(t.slice(0, 8192), false); add('from-hex', {}, ops.textScore(b) > 0.9 ? 'hex that decodes to text: "' + ops._preview(b, 32) + '"' : 'hex (' + b.length + ' bytes)'); } catch (_) { /* not hex */ }
    }
    const longB64 = /[A-Za-z0-9+/]{60,}={0,2}/.exec(sample);
    if (longB64 && longB64[0].length < t.length - 4) add('extract', { what: 'base64', which: 'longest', min: 40 }, 'a Base64 blob of ' + longB64[0].length + '+ characters inside the text', 'Extract the Base64 blob');
    if (count(/%[0-9a-fA-F]{2}/g) >= 3) add('url-decode', {}, 'URL-encoded characters (%XX)');
    if (count(/&#(?:x[0-9a-fA-F]+|\d+);/gi) >= 3) add('html-entities', {}, 'HTML character references (&#…;)');
    if (count(/\bChr[WB]?\$?\s*\(|\[char\]|fromCharCode\s*\(/gi) >= 2) add('char-codes', {}, 'character codes (Chr / [char] / fromCharCode)');
    else if (t.length >= 8 && /^[\s[({@]*\d{2,3}(?:[\s,;]+\d{2,3}){3,}[\s\])};]*$/.test(t.slice(0, 4096))) add('char-codes', {}, 'a list of character codes');
    if (count(/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}/g) >= 3) add('unescape', {}, 'escaped characters (\\x.., \\u....)');
    if (count(/["']\s*[+&]\s*["']/g) >= 2) add('fold-concat', {}, 'strings joined with + or &');
    if (count(/[A-Za-z]\^[A-Za-z]/g) >= 3) add('remove-chars', { set: '^' }, 'carets inside words (cmd.exe)');
    if (count(/[A-Za-z]`[A-Za-z]/g) >= 3) add('remove-chars', { set: '`' }, 'backticks inside words (PowerShell)');
    if (/(?:ptth|sptth|llehsrewop|exe\.|xei|gnirtsdaolnwod|tcejbo-wen)/i.test(sample)) add('reverse', { by: 'chars' }, 'words written backwards ("ptth", "llehsrewop"…)');
    if (count(/StrReverse\s*\(|\.reverse\(\)|\[-1\.\.-/gi)) add('reverse', { by: 'chars' }, 'the script reverses a string');
    // The script's language: its deobfuscator.
    if (/\$\w+\s*=|-join\b|\biex\b|Invoke-Expression|FromBase64String|-bxor\b|\[Convert\]/i.test(sample)) add('deob-ps', {}, 'PowerShell');
    if (/%[A-Za-z_]\w*:~-?\d|\bset\s+\w+=|^@echo off/im.test(sample)) add('deob-cmd', {}, 'cmd.exe batch');
    if (/\b_0x[0-9a-f]{4,}\b|eval\(function\(p,a,c,k,e|\bvar\s+\w+\s*=\s*\[|String\.fromCharCode\s*\(|\.split\(\s*['"]['"]\s*\)\.reverse\(\)|\bActiveXObject\b/.test(sample)) add('deob-js', {}, 'JavaScript / JScript');
    if (/\bChrW?\$?\s*\(|\bStrReverse\s*\(|^[^\S\r\n\u2028\u2029]*Execute(?:Global)?\s|\bCreateObject\s*\(|^[^\S\r\n\u2028\u2029]*Attribute\s+VB_/im.test(sample)) add('deob-vbs', {}, 'VBScript / VBA');
    if (/\b(?:StrReverse|Replace|unescape|atob)\s*\(\s*["']/i.test(sample)) add('unwrap-call', {}, 'a decoding call around a literal: decode the literal, then unwrap the call');
    if (/<\?php|\beval\s*\(\s*(?:gzinflate|base64_decode|str_rot13)/i.test(sample)) add('deob-php', {}, 'PHP');
    if (/\bexec\s*\(|\bimport\s+(?:base64|zlib|marshal)\b|\bcodecs\.decode/.test(sample)) add('deob-py', {}, 'Python');
    if (/\$\{\w+:\d+:\d+\}|\$'\\x|\bbase64\s+-d\b|\|\s*(?:ba)?sh\b/.test(sample)) add('deob-bash', {}, 'Bash');
    if (/\bASCII character\b|\bcharacter id\b|\bdo shell script\b/i.test(sample)) add('deob-applescript', {}, 'AppleScript');
    return out.slice(0, max || 6);
  }

  // A recipe as plain data, without the sample text (for keeping a
  // recipe, or for a test). Hand edits keep only their positions.
  function toJSON(recipe) {
    return recipe.steps.map(s => {
      const o = { op: s.op, params: s.params };
      if (!s.enabled) o.enabled = false;
      if (s.scope) o.scope = s.scope;
      if (s.edit) o.edit = s.edit;
      return o;
    });
  }

  function fromJSON(input, steps) {
    const r = create(input);
    for (const s of steps || []) {
      addStep(r, s.op, s.params, null, {
        enabled: s.enabled !== false,
        scope: s.scope || null,
        edit: s.edit ? { splices: s.edit.splices.map(x => Object.assign({ pre: '' }, x)) } : null,
      });
    }
    return r;
  }

  // ── History: undo and redo of changes to the steps ────────────────────
  //
  //   h = { past: [entry], future: [entry], bytes, burst }
  //   entry = { label, about, at, steps: [step copy], input?, bytes }
  //
  // An entry is the steps as they were before a change (a deep copy of
  // each: id, op, params, enabled, scope, edit), with a label for it
  // ("remove step 3, XOR with a key"), the step it was about (`about`, an
  // id) and the place to go to when that step is not there (`at`, an
  // index; -1 the input). The view records an entry just
  // before it makes each change; `undo` puts the steps back as the entry
  // has them and keeps the steps it replaced as an entry of `future`,
  // which `redo` puts back the same way. A new entry empties `future`.
  //
  // The input is in no entry, and undo never changes it: what was typed
  // there is the field's own to undo. The exception is an input replaced
  // whole (a file loaded, a paste on the page): its entry is recorded with
  // `{ input: true }` and holds the input it replaced, by reference; undo
  // puts that back and its `future` entry holds the input undo replaced.
  //
  // Restoring keeps the live step objects whose id is in the entry (their
  // fields are written in place), so whatever holds a step (a card)
  // still holds it; a step the entry has and the recipe lost comes back
  // with its id.
  //
  // Bounds, over `past` and `future` together: HISTORY_MAX entries, and
  // SCRATCH_HISTORY_BYTES for what they hold, counted as they hold it:
  // every string (2 bytes a UTF-16 unit: the label, each parameter's
  // key and value, a scope's text, each splice's text) and byte array (a
  // replaced input of bytes, a parameter of bytes), and 16 bytes for any
  // other value or object. Nothing is shared between entries in the
  // count, so it is never under what they hold. A new change, and a
  // redo, keep their entry by dropping the oldest entries of `past` past
  // either bound: one for one past HISTORY_MAX (the history is of the
  // last 100 changes), and those the byte budget drops are counted
  // (`dropped`) for the view to say. An undo drops no entry of `past`:
  // its redo entry is kept only when it fits beside all the history
  // holds (see `step`). An entry that does not fit alone is not kept, and
  // then neither is any entry before it (undoing one of them would undo
  // the change that was not kept with it): `record` says so (`kept:
  // false`), and the change is made all the same. An undo or a redo
  // whose own entry cannot be kept drops it and the entries behind it on
  // its side (they cannot be reached without it), never one of the other
  // side, and says how many (`kept: false`, `lost`; see `step`).
  //
  // A burst (`opts.burst`, a key such as one field of one step): changes
  // recorded one after another with the same key make one entry, the
  // first one's. Any other entry, an undo or a redo ends it, and so does
  // `endBurst` (the field lost focus).

  const HISTORY_MAX = 100;
  const HISTORY_BYTES = () => (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS.SCRATCH_HISTORY_BYTES) || 64 * 1024 * 1024;
  const SLOT = 16;

  function history() {
    return { past: [], future: [], bytes: 0, burst: null };
  }

  // A deep copy of plain data (a step's params, scope or edit), adding
  // what it holds to `acc.n`. Anything that is not a string, a byte
  // array, an array or a plain object is kept as it is.
  function copyData(v, acc, depth) {
    if (typeof v === 'string') { acc.n += 2 * v.length; return v; }
    if (v === null || typeof v !== 'object') { acc.n += SLOT; return v; }
    if (depth > 32) throw new Error('The step holds data nested too deep to keep in the undo history.');
    if (v instanceof Uint8Array) { acc.n += SLOT + v.length; return v.slice(); }
    if (Array.isArray(v)) {
      acc.n += SLOT;
      const out = new Array(v.length);
      for (let i = 0; i < v.length; i++) out[i] = copyData(v[i], acc, depth + 1);
      return out;
    }
    if (Object.prototype.toString.call(v) !== '[object Object]') { acc.n += SLOT; return v; }
    acc.n += SLOT;
    const out = {};
    for (const k of Object.keys(v)) {
      acc.n += 2 * k.length;
      out[k] = copyData(v[k], acc, depth + 1);
    }
    return out;
  }

  // What a value of the recipe (the input) holds, in bytes.
  function valueBytes(v) {
    if (!v) return SLOT;
    if (O().isBytes(v)) return SLOT + v.bytes.length;
    return SLOT + 2 * String(v.text).length;
  }

  // The recipe's steps as an entry.
  function snapshot(recipe, label, about, at, withInput) {
    const acc = { n: SLOT + 2 * String(label).length };
    const steps = recipe.steps.map(st => {
      acc.n += SLOT;
      return {
        id: st.id,
        op: copyData(st.op, acc, 0),
        params: copyData(st.params, acc, 0),
        enabled: st.enabled !== false,
        scope: copyData(st.scope || null, acc, 0),
        edit: copyData(st.edit || null, acc, 0),
      };
    });
    const e = { label: String(label), about: about == null ? null : about, at: at == null ? -1 : at, steps, bytes: 0 };
    if (withInput) { e.input = recipe.input; acc.n += valueBytes(recipe.input); }
    e.bytes = acc.n;
    return e;
  }

  // Put the steps of `e` (and its input, if it holds one) into `recipe`.
  function restore(recipe, e) {
    const live = new Map(recipe.steps.map(st => [st.id, st]));
    const steps = e.steps.map(c => {
      const st = live.get(c.id) || { id: c.id };
      st.op = c.op;
      st.params = c.params;
      st.enabled = c.enabled;
      st.scope = c.scope;
      st.edit = c.edit;
      return st;
    });
    recipe.steps.splice(0, recipe.steps.length, ...steps);
    for (const st of steps) if (st.id >= recipe.seq) recipe.seq = st.id + 1;
    if ('input' in e) recipe.input = e.input;
  }

  const total = (h) => h.past.length + h.future.length;

  // Drop the oldest entries of `past`, all but the newest `keep`, until
  // both bounds hold. Returns how many the byte budget dropped: those
  // the bound of entries drops first (one for one) are not counted, and
  // only then do entries go for the bytes. Dropping by both in one loop
  // would drop the same entries; this tells the two apart.
  function trim(h, keep) {
    const k = keep || 0;
    const max = HISTORY_BYTES();
    while (total(h) > HISTORY_MAX && h.past.length > k) h.bytes -= h.past.shift().bytes;
    let dropped = 0;
    while (h.bytes > max && h.past.length > k) { h.bytes -= h.past.shift().bytes; dropped++; }
    return dropped;
  }

  function clear(h) {
    h.past.length = 0;
    h.future.length = 0;
    h.bytes = 0;
  }

  // Record the recipe as it is, before a change: `opts.about` (the id of
  // the step it is about), `opts.at` (the place without it), `opts.input`
  // (the change replaces the input whole), `opts.burst` (see above).
  // Returns { kept, joined, entry, dropped }: `kept` false when the
  // entry does not fit the bounds even alone, and the history is then
  // empty; `dropped`, how many of the oldest entries the byte budget
  // made go to keep it.
  function record(h, recipe, label, opts) {
    const o = opts || {};
    for (const e of h.future) h.bytes -= e.bytes;
    h.future.length = 0;
    if (o.burst != null && h.burst === o.burst && h.past.length) return { kept: true, joined: true, entry: h.past[h.past.length - 1], dropped: 0 };
    h.burst = o.burst == null ? null : o.burst;
    let e;
    try {
      e = snapshot(recipe, label, o.about, o.at, !!o.input);
    } catch (_) {
      e = null;
    }
    if (!e || e.bytes > HISTORY_BYTES()) {
      clear(h);
      h.burst = null;
      return { kept: false, joined: false, entry: null, dropped: 0 };
    }
    h.past.push(e);
    h.bytes += e.bytes;
    const dropped = trim(h, 1);
    return { kept: true, joined: false, entry: e, dropped };
  }

  // Move the newest entry of `from` to `to`, by way of the recipe: the
  // entry's steps go into the recipe and the recipe's steps, as they
  // were, become the entry pushed on `to`. Returns null when `from` is
  // empty, else { label, about, at, input, kept, lost, dropped } (`kept`
  // false: the entry for `to` could not be kept, and neither could the
  // `lost` entries of `to` behind it, which cannot be reached without
  // it; `dropped`: the oldest entries of `past` the byte budget made go
  // on a redo).
  //
  // An undo costs no undo entry: its redo entry is kept only when it
  // fits beside every entry the history holds (the undo entries left
  // and the redo entries). A redo keeps its undo entry when it fits
  // beside every redo entry left, and then the oldest entries of `past`
  // go, as for `record`, until the bounds hold. An entry not kept goes
  // with all of `to`, and nothing of `from` goes.
  function step(h, recipe, from, to) {
    h.burst = null;
    const e = from.pop();
    if (!e) return null;
    h.bytes -= e.bytes;
    let back = null;
    try {
      back = snapshot(recipe, e.label, e.about, e.at, 'input' in e);
    } catch (_) {
      back = null;
    }
    restore(recipe, e);
    const out = { label: e.label, about: e.about, at: e.at, input: 'input' in e, kept: true, lost: 0, dropped: 0 };
    const undoing = to === h.future;
    // What must fit beside `back`: on an undo all the history holds, on
    // a redo the redo entries left (the undo entries below may go).
    let fixed = 0, count = 0;
    if (undoing) { fixed = h.bytes; count = total(h); } else { for (const x of h.future) fixed += x.bytes; count = h.future.length; }
    if (back && fixed + back.bytes <= HISTORY_BYTES() && count + 1 <= HISTORY_MAX) {
      to.push(back);
      h.bytes += back.bytes;
      // Only entries of `past` below `back` go: what is left fits.
      if (!undoing) out.dropped = trim(h, 1);
      return out;
    }
    out.kept = false;
    out.lost = to.length;
    for (const x of to) h.bytes -= x.bytes;
    to.length = 0;
    return out;
  }

  function undo(h, recipe) { return step(h, recipe, h.past, h.future); }
  function redo(h, recipe) { return step(h, recipe, h.future, h.past); }

  function endBurst(h, key) {
    if (key == null || h.burst === key) h.burst = null;
  }

  return {
    create, addStep, addError, removeStep, moveStep, indexOf, makeStep,
    diff, recordEdit, undoEdit, applyEdits, editJoins,
    history, record, undo, redo, endBurst, HISTORY_MAX,
    run, runStep, firstToRun, valueAt, auto, hints, toJSON, fromJSON, sig,
  };
})();
