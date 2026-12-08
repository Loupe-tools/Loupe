'use strict';
// ════════════════════════════════════════════════════════════════════════════
// renderer-helpers.js — shared renderer/dispatch primitives
//
// Canonical chokepoints for IOC emission and risk calibration that every
// format handler should route through instead of hand-rolling local
// `refs.push` arrays or bespoke `findings.externalRefs = …` assignments.
// Loaded immediately after constants.js (pushIOC / escalateRisk / IOC.*).
// ════════════════════════════════════════════════════════════════════════════

/**
 * Push a prebuilt IOC row into `findings.externalRefs` via `pushIOC()`.
 * @param {object} findings
 * @param {object} ref  Prebuilt entry (`type`, `url`, `severity`, …).
 */
function pushExternalRef(findings, ref) {
  pushIOC(findings, Object.assign({ bucket: 'externalRefs' }, ref));
}

/**
 * `s` without its tags: what `s.replace(/<[^>]*>/g, '')` repeated until
 * nothing changes leaves (each `<` up to the next `>` goes), in one pass
 * and linear time. The regex retried every `<` after the last `>`
 * against the rest of the text; after one pass no `<` has a `>` after
 * it, so one pass is also the fixed point.
 * @param {string} s
 * @returns {string}
 */
function stripTagsText(s) {
  let out = '';
  let i = 0;
  for (;;) {
    const lt = s.indexOf('<', i);
    if (lt < 0) break;
    const gt = s.indexOf('>', lt + 1);
    if (gt < 0) break;
    out += s.slice(i, lt);
    i = gt + 1;
  }
  return out + s.slice(i);
}

/**
 * Where the last `</name …>` closing tag of a text ends, or 0 when it has
 * none. A pattern that runs from an opening tag to its closing tag
 * (`<script…>[\s\S]*?<\/script\b[^>]*>`) scans from every opener to
 * the end of the text when no closer follows, so many openers and no
 * closer cost the text's length squared; searching only up to here
 * gives every opener it tries a closer, and finds the same matches (none
 * can end after the last closer).
 * @param {string} text
 * @param {string} name  tag name (letters, digits, `:`)
 * @returns {number}
 */
function lastCloseTagEnd(text, name) {
  const gt = text.lastIndexOf('>');
  if (gt < 0) return 0;
  /* safeRegex: builtin */
  const re = new RegExp('<\\/' + name + '\\b', 'gi');
  let last = -1;
  let m;
  while ((m = re.exec(text)) !== null) { if (m.index < gt) last = m.index; else break; }
  return last < 0 ? 0 : text.indexOf('>', last) + 1;
}

/**
 * The `<script … language=X …>…</script>` blocks of a text, as
 * `/<script[^>]*language\s*=\s*["']?([^"'\s>]+)["']?[^>]*>([\s\S]*?)<\/script>/gi`
 * finds them, a tag at a time: that regex tried each `<script` against the
 * rest of the file, so many tags with no `</script>` after them cost the
 * file's length squared.
 * @param {string} text
 * @returns {Array<{language: string, code: string}>}  code untrimmed
 */
function scriptBlocksWithLanguage(text) {
  const out = [];
  const open = /<script/gi;
  const close = /<\/script>/gi;
  const tag = /^<script[^>]*language\s*=\s*["']?([^"'\s>]+)["']?[^>]*>$/i;
  let m;
  while ((m = open.exec(text)) !== null) {
    const gt = text.indexOf('>', m.index);
    if (gt < 0) break;
    const t = tag.exec(text.slice(m.index, gt + 1));
    if (!t) continue;
    close.lastIndex = gt + 1;
    const c = close.exec(text);
    if (!c) break;
    out.push({ language: t[1], code: text.slice(gt + 1, c.index) });
    open.lastIndex = c.index + c[0].length;
  }
  return out;
}

/**
 * Mirror `findings.detections[]` into `externalRefs` as `IOC.PATTERN` rows.
 * Appends — does not overwrite existing externalRefs.
 * @param {object} findings
 */
function mirrorDetectionsToExternalRefs(findings) {
  if (!findings || !Array.isArray(findings.detections)) return;
  for (const d of findings.detections) {
    if (!d || !d.name) continue;
    pushExternalRef(findings, {
      type: IOC.PATTERN,
      url: `${d.name} — ${d.description || ''}`,
      severity: d.severity || 'medium',
    });
  }
}

/**
 * Evidence-derived risk calibration from `externalRefs` severity counts.
 * See CONTRIBUTING.md → Risk Tier Calibration.
 * @param {object} findings
 */
function calibrateRiskFromEvidence(findings) {
  if (!findings) return;
  const refs = findings.externalRefs || [];
  const highs = refs.filter(r => r && r.severity === 'high').length;
  const hasCrit = refs.some(r => r && r.severity === 'critical');
  const hasMed = refs.some(r => r && r.severity === 'medium');
  if (hasCrit) escalateRisk(findings, 'critical');
  else if (highs >= 2) escalateRisk(findings, 'high');
  else if (highs >= 1) escalateRisk(findings, 'medium');
  else if (hasMed) escalateRisk(findings, 'low');
}

/**
 * The tier a renderer's own evidence supports, counted over distinct
 * evidence groups rather than raw rows. One rule for every renderer that
 * tiers on evidence (PE / ELF / Mach-O through `BinaryClass`, browser
 * extensions, MSIX / App Installer, ClickOnce, X.509):
 *
 *   any critical row            → critical
 *   high rows in ≥ 2 groups     → high
 *   high rows in 1 group        → medium
 *   medium rows in ≥ 2 groups   → medium
 *   otherwise                   → low
 *
 * A group is one independent fact about the file. Rows that are different
 * views of the same fact (three broad host patterns, an HTTP codebase and
 * the silent install that uses it) share a group, so piling them up never
 * raises the tier. A row whose group is '' never counts: it is context or
 * build hygiene, shown but not evidence. Low / info rows never count.
 *
 * The tier is never above the most severe counted row, so the rows that
 * produced it always explain it (`Verdict.compute`).
 *
 * @param {Array<{severity:string, group:string}>} rows
 * @returns {{ tier: 'low'|'medium'|'high'|'critical',
 *             highGroups: string[], mediumGroups: string[] }}
 */
function evidenceTier(rows) {
  const high = new Set();
  const medium = new Set();
  let critical = false;
  for (const r of (Array.isArray(rows) ? rows : [])) {
    if (!r || !r.group) continue;
    if (r.severity === 'critical') { critical = true; high.add(r.group); }
    else if (r.severity === 'high') high.add(r.group);
    else if (r.severity === 'medium') medium.add(r.group);
  }
  for (const g of high) medium.delete(g);
  let tier = 'low';
  if (critical) tier = 'critical';
  else if (high.size >= 2) tier = 'high';
  else if (high.size === 1) tier = 'medium';
  else if (medium.size >= 2) tier = 'medium';
  return { tier, highGroups: [...high].sort(), mediumGroups: [...medium].sort() };
}

/**
 * Map an accumulated numeric `riskScore` to a tier name. Used by the PGP
 * renderer.
 * @param {number} score
 * @returns {'low'|'medium'|'high'|'critical'}
 */
function riskLevelFromScore(score) {
  const n = typeof score === 'number' && Number.isFinite(score) ? score : 0;
  if (n >= 50) return 'critical';
  if (n >= 30) return 'high';
  if (n >= 10) return 'medium';
  return 'low';
}

/**
 * End of analysis for the score-based PGP renderer.
 * Mirrors detections into externalRefs, derives tier from riskScore,
 * escalates monotonically, then lifts again from evidence if IOC rows
 * demand a higher tier (never downgrades the score-derived floor).
 * @param {object} findings
 */
function finalizeScoreBasedRisk(findings) {
  if (!findings) return;
  if (!Array.isArray(findings.externalRefs)) findings.externalRefs = [];
  mirrorDetectionsToExternalRefs(findings);
  findings.riskLevel = riskLevelFromScore(findings.riskScore);
  escalateRisk(findings, findings.riskLevel);
  calibrateRiskFromEvidence(findings);
}

// The indicators in strings an analyser worked out that are not in the
// file's text as they are (a reassembled script, a command line read out
// of a table), so the indicator sweep cannot see them: URLs, addresses,
// hosts, emails and paths, through the sweep's own extractor
// (`extractInterestingStringsCore`, src/ioc-extract.js), each with `note`
// and rated at least `floor` (what the analyser found them in says more
// than the sweep's default for their type). At most 64 strings, the first
// 64 KB of each.
function pushTextIocs(findings, texts, note, floor) {
  const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  if (typeof extractInterestingStringsCore !== 'function' || !findings) return;
  const KEEP = new Set([IOC.URL, IOC.IP, IOC.DOMAIN, IOC.HOSTNAME, IOC.EMAIL, IOC.FILE_PATH, IOC.UNC_PATH]);
  const seen = new Set();
  for (const t of (texts || []).slice(0, 64)) {
    if (typeof t !== 'string' || !t) continue;
    let out;
    try { out = extractInterestingStringsCore(t.slice(0, 65536), {}); } catch (e) { continue; } // loupe-allow:silent-catch
    for (const r of out.findings || []) {
      if (!r || !KEEP.has(r.type) || !r.url || seen.has(r.type + '|' + r.url)) continue;
      seen.add(r.type + '|' + r.url);
      const sev = r.severity || 'info';
      pushIOC(findings, { type: r.type, value: r.url, severity: floor && (RANK[sev] || 0) < (RANK[floor] || 0) ? floor : sev, note });
    }
  }
}
