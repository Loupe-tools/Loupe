'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

function loadHelpers() {
  return loadModules(['src/renderer-helpers.js'], {
    shims: {
      pushIOC(findings, opts) {
        const bucket = opts.bucket || 'externalRefs';
        if (!findings[bucket]) findings[bucket] = [];
        findings[bucket].push(opts);
      },
      escalateRisk(findings, tier) {
        const order = { low: 0, medium: 1, high: 2, critical: 3 };
        const cur = findings.risk || 'low';
        if (order[tier] > order[cur]) findings.risk = tier;
      },
      IOC: { PATTERN: 'pattern' },
    },
    expose: [
      'calibrateRiskFromEvidence',
      'mirrorDetectionsToExternalRefs',
      'pushExternalRef',
      'riskLevelFromScore',
      'finalizeScoreBasedRisk',
      'evidenceTier',
      'IOC',
    ],
  });
}

test('calibrateRiskFromEvidence escalates from externalRefs severity counts', () => {
  const { calibrateRiskFromEvidence } = loadHelpers();
  const findings = {
    risk: 'low',
    externalRefs: [
      { severity: 'medium' },
      { severity: 'high' },
      { severity: 'high' },
    ],
  };
  calibrateRiskFromEvidence(findings);
  assert.equal(findings.risk, 'high');
});

test('calibrateRiskFromEvidence respects monotonic escalateRisk (no downgrade)', () => {
  const { calibrateRiskFromEvidence } = loadHelpers();
  const findings = {
    risk: 'critical',
    externalRefs: [{ severity: 'low' }],
  };
  calibrateRiskFromEvidence(findings);
  assert.equal(findings.risk, 'critical');
});

test('riskLevelFromScore boundary pins', () => {
  const { riskLevelFromScore } = loadHelpers();
  assert.equal(riskLevelFromScore(9), 'low');
  assert.equal(riskLevelFromScore(10), 'medium');
  assert.equal(riskLevelFromScore(29), 'medium');
  assert.equal(riskLevelFromScore(30), 'high');
  assert.equal(riskLevelFromScore(49), 'high');
  assert.equal(riskLevelFromScore(50), 'critical');
  assert.equal(riskLevelFromScore(Number.NaN), 'low');
});

test('finalizeScoreBasedRisk mirrors score tier then lifts from evidence', () => {
  const { finalizeScoreBasedRisk } = loadHelpers();
  const findings = {
    riskScore: 40,
    detections: [{ name: 'Private Key Detected', description: 'test', severity: 'high' }],
    externalRefs: [],
  };
  finalizeScoreBasedRisk(findings);
  assert.equal(findings.riskLevel, 'high');
  assert.equal(findings.risk, 'high');
  assert.equal(findings.externalRefs.length, 1);
});

test('finalizeScoreBasedRisk does not downgrade score tier via evidence calibration', () => {
  const { finalizeScoreBasedRisk } = loadHelpers();
  const findings = {
    riskScore: 40,
    detections: [{ name: 'Private Key Detected', description: 'test', severity: 'high' }],
    externalRefs: [],
  };
  finalizeScoreBasedRisk(findings);
  // One high ref → evidence-only path would be medium; score floor stays high.
  assert.equal(findings.risk, 'high');
});

test('finalizeScoreBasedRisk lifts when critical evidence exceeds score tier', () => {
  const { finalizeScoreBasedRisk } = loadHelpers();
  const findings = {
    riskScore: 15,
    detections: [{
      name: 'Unprotected PGP Private Key',
      description: 'test',
      severity: 'critical',
    }],
    externalRefs: [],
  };
  finalizeScoreBasedRisk(findings);
  assert.equal(findings.riskLevel, 'medium');
  assert.equal(findings.risk, 'critical');
});

test('finalizeScoreBasedRisk: critical evidence lifts a low score floor', () => {
  const { finalizeScoreBasedRisk, IOC } = loadHelpers();
  const findings = {
    detections: [{ name: 'SyntheticHigh', description: 'misaligned', severity: 'critical' }],
    riskScore: 0,   // score floor → 'low'
    externalRefs: [],
  };
  finalizeScoreBasedRisk(findings);
  assert.equal(findings.riskLevel, 'low');      // score floor preserved
  assert.equal(findings.risk, 'critical');      // but evidence lifts to critical
  // And mirror produced an externalRefs PATTERN row
  assert.ok(findings.externalRefs.some(r => r.type === IOC.PATTERN && r.severity === 'critical'));
});

test('finalizeScoreBasedRisk: score-tier-critical + low evidence stays critical', () => {
  const { finalizeScoreBasedRisk } = loadHelpers();
  const findings = { detections: [], riskScore: 100, externalRefs: [] };
  finalizeScoreBasedRisk(findings);
  assert.equal(findings.riskLevel, 'critical');
  assert.equal(findings.risk, 'critical');      // no downgrade from low evidence
});
// ── evidenceTier ──────────────────────────────────────────────────────────
const rows = (...spec) => spec.map(s => { const [severity, group] = s.split(':'); return { severity, group }; });

test('evidenceTier: one high group is medium, two are high', () => {
  const { evidenceTier } = loadHelpers();
  assert.equal(evidenceTier(rows('high:access')).tier, 'medium');
  assert.equal(evidenceTier(rows('high:access', 'high:exposure')).tier, 'high');
});

test('evidenceTier: rows in one group count once, however many there are', () => {
  const { evidenceTier } = loadHelpers();
  // uBlock Origin: three broad host patterns, an all-pages content script.
  const r = evidenceTier(rows('high:access', 'high:access', 'high:access', 'high:access', 'medium:exposure'));
  assert.equal(r.tier, 'medium');
  assert.deepEqual([...r.highGroups], ['access']);
  assert.deepEqual([...r.mediumGroups], ['exposure']);
});

test('evidenceTier: medium rows need two groups to leave low', () => {
  const { evidenceTier } = loadHelpers();
  assert.equal(evidenceTier(rows('medium:reach', 'medium:reach', 'medium:reach')).tier, 'low');
  assert.equal(evidenceTier(rows('medium:reach', 'medium:persistence')).tier, 'medium');
});

test('evidenceTier: a medium row in a group that also has a high row adds nothing', () => {
  const { evidenceTier } = loadHelpers();
  const r = evidenceTier(rows('high:transport', 'medium:transport'));
  assert.equal(r.tier, 'medium');
  assert.equal(r.mediumGroups.length, 0);
});

test('evidenceTier: any critical row is critical', () => {
  const { evidenceTier } = loadHelpers();
  assert.equal(evidenceTier(rows('critical:hijack')).tier, 'critical');
});

test('evidenceTier: rows without a group, and low / info rows, never count', () => {
  const { evidenceTier } = loadHelpers();
  assert.equal(evidenceTier(rows('critical:', 'high:', 'low:crypto', 'info:x')).tier, 'low');
  assert.equal(evidenceTier([null, undefined, {}]).tier, 'low');
  assert.equal(evidenceTier(undefined).tier, 'low');
});

test('evidenceTier: the tier is never above the most severe counted row', () => {
  const { evidenceTier } = loadHelpers();
  const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
  const sev = ['low', 'medium', 'high', 'critical'];
  for (let n = 0; n < 200; n++) {
    const list = [];
    for (let i = 0; i < 1 + (n % 6); i++) list.push({ severity: sev[(n * 7 + i * 3) % 4], group: 'g' + ((n + i) % 3) });
    const top = Math.max(1, ...list.map(r => RANK[r.severity]));
    assert.ok(RANK[evidenceTier(list).tier] <= top);
  }
});
