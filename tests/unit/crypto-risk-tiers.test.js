'use strict';

const fs = require('fs');
const path = require('path');
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules(
  [
    'src/constants.js',
    'src/renderer-helpers.js',
    'src/renderers/x509-renderer.js',
    'src/renderers/pgp-renderer.js',
  ],
  { expose: ['X509Renderer', 'PgpRenderer', 'IOC'] },
);

const { X509Renderer, PgpRenderer, IOC } = ctx;

function analyzeFixture(Renderer, rel) {
  const abs = path.join(process.cwd(), rel);
  const buf = fs.readFileSync(abs);
  const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  return new Renderer().analyzeForSecurity(ab, path.basename(rel));
}

// X.509 tiers come from distinct evidence groups (`evidenceTier`): a
// certificate or key file is not hostile by itself. PGP still sums a
// score (`finalizeScoreBasedRisk`).
const PINS = [
  {
    // Expired (low) and self-signed (medium, one group): low.
    renderer: 'x509',
    path: 'examples/crypto/example-expired.crt',
    risk: 'low',
    riskLevel: 'low',
  },
  {
    renderer: 'x509',
    path: 'examples/crypto/example-selfsigned.pem',
    risk: 'low',
    riskLevel: 'low',
  },
  {
    // Private key (high) + self-signed leaf + 1024-bit RSA (medium):
    // one high group, so medium.
    renderer: 'x509',
    path: 'examples/crypto/example-with-key.pem',
    risk: 'medium',
    riskLevel: 'medium',
  },
  {
    renderer: 'x509',
    path: 'examples/crypto/google-chain.pem',
    risk: 'low',
    riskLevel: 'low',
  },
  {
    renderer: 'pgp',
    path: 'examples/crypto/private-example.key',
    risk: 'critical',
    riskLevel: 'critical',
    riskScore: 225,
  },
];

for (const pin of PINS) {
  const label = `${pin.renderer}: ${pin.path}`;
  test(`crypto risk tier pin — ${label}`, () => {
    const Renderer = pin.renderer === 'x509' ? X509Renderer : PgpRenderer;
    const findings = analyzeFixture(Renderer, pin.path);
    assert.equal(findings.risk, pin.risk, `${label} risk`);
    assert.equal(findings.riskLevel, pin.riskLevel, `${label} riskLevel`);
    if (pin.riskScore !== undefined) {
      assert.equal(
        findings.riskScore,
        pin.riskScore,
        `${label} riskScore exact ${pin.riskScore} (got ${findings.riskScore})`,
      );
    }
    assert.ok(Array.isArray(findings.externalRefs) && findings.externalRefs.length >= 1,
      `${label} must mirror detections into externalRefs`);
    assert.ok(
      findings.externalRefs.every(r => r && r.type === IOC.PATTERN),
      `${label} externalRefs must all be IOC.PATTERN rows`,
    );
  });
}