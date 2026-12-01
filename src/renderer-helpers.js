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