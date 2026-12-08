'use strict';
// package-risk-tiers.test.js — the tier of browser extensions, MSIX /
// App Installer packages and ClickOnce manifests comes from distinct
// evidence groups (`evidenceTier`), not a sum of rows. Broad reach that
// ordinary software asks for (an ad blocker's <all_urls>, a desktop
// app's runFullTrust, a FullTrust ClickOnce app) is at most medium; high
// needs a second, independent problem.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const ctx = loadModules([
  'vendor/jszip.min.js',
  'src/constants.js',
  'src/renderer-helpers.js',
  'src/inner-files.js',
  'src/renderers/protobuf-reader.js',
  'src/renderers/x509-renderer.js',
  'src/renderers/browserext-renderer.js',
  'src/renderers/msix-renderer.js',
  'src/renderers/clickonce-renderer.js',
], { expose: ['BrowserExtRenderer', 'MsixRenderer', 'ClickOnceRenderer', 'evidenceTier'] });
const { BrowserExtRenderer, MsixRenderer, ClickOnceRenderer, evidenceTier } = ctx;

const REPO = path.join(__dirname, '..', '..');
function fixture(rel) {
  const b = fs.readFileSync(path.join(REPO, rel));
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
}
const tierOf = (risks) => evidenceTier(risks.map(r => ({ severity: r.sev, group: r.group }))).tier;
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };

// ── Browser extensions ────────────────────────────────────────────────────

test('browserext: uBlock Origin is medium — broad reach, one evidence group', async () => {
  const f = await new BrowserExtRenderer().analyzeForSecurity(fixture('examples/browser-extensions/ublock-example.xpi'), 'u.xpi');
  assert.equal(f.risk, 'medium');
  assert.ok(f.externalRefs.some(r => r.severity === 'high' && /Broad host permission/.test(r.url)),
    'the broad host grant is still shown, and explains the tier');
  assert.ok(!f.externalRefs.some(r => r.severity === 'critical'));
});

test('browserext: a small extension with ordinary permissions is low', async () => {
  const f = await new BrowserExtRenderer().analyzeForSecurity(fixture('examples/browser-extensions/benign-firefox.xpi'), 'b.xpi');
  assert.equal(f.risk, 'low');
  assert.ok(!(f.interestingStrings || []).some(r => /permission: storage/.test(r.url)), 'storage is a standard API');
});

test('browserext: web page → extension → native binary is critical, with its row', async () => {
  const f = await new BrowserExtRenderer().analyzeForSecurity(fixture('examples/browser-extensions/suspicious-chrome.crx'), 's.crx');
  assert.equal(f.risk, 'critical');
  assert.ok(f.externalRefs.some(r => r.severity === 'critical' && /externally_connectable/.test(r.url)));
});

test('browserext: nativeMessaging + <all_urls> is a password manager, not critical', () => {
  const r = new BrowserExtRenderer();
  const p = Object.assign(r._emptyParsed(), {
    containerKind: 'xpi', hasMozillaSig: true,
    permissions: ['nativeMessaging', 'webRequestBlocking', 'privacy', 'management', 'storage'],
    hostPermissions: ['<all_urls>'],
    contentScripts: [{ matches: ['<all_urls>'], js: ['c.js'] }],
  });
  assert.equal(tierOf(r._assess(p)), 'medium');
});

test('browserext: a second independent problem makes it high', () => {
  const r = new BrowserExtRenderer();
  const base = { containerKind: 'crx', crxVersion: 2, hostPermissions: ['<all_urls>'] };
  const httpUpdate = Object.assign(r._emptyParsed(), base, { updateUrl: 'http://updates.example.net/x.xml' });
  assert.equal(tierOf(r._assess(httpUpdate)), 'high');
  const wideOpen = Object.assign(r._emptyParsed(), base, { externallyConnectable: { matches: ['<all_urls>'], ids: [] } });
  assert.equal(tierOf(r._assess(wideOpen)), 'high');
  const evalOnly = Object.assign(r._emptyParsed(), base, { contentSecurityPolicy: "script-src 'self' 'unsafe-eval'" });
  assert.equal(tierOf(r._assess(evalOnly)), 'medium', 'unsafe-eval alone is a medium row');
});

test('browserext: CSP rows read script sources only', () => {
  const r = new BrowserExtRenderer();
  const p = Object.assign(r._emptyParsed(), {
    containerKind: 'xpi', hasMozillaSig: true,
    contentSecurityPolicy: "script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src http://127.0.0.1:1234 http://api.example.net",
  });
  assert.equal(r._assess(p).length, 0);
  const mv3 = Object.assign(r._emptyParsed(), {
    containerKind: 'crx', crxVersion: 2,
    contentSecurityPolicy: "extension_pages: script-src 'self' http://cdn.example.net  •  sandbox: sandbox allow-scripts",
  });
  assert.ok(r._assess(mv3).some(x => x.sev === 'high' && /plain HTTP/.test(x.msg)));
});

// ── MSIX / App Installer ──────────────────────────────────────────────────

function msixParsed(extra) {
  return Object.assign({
    containerKind: 'package', hasSignature: true, capabilities: [], applications: [], dependencies: [],
  }, extra);
}

test('msix: a signed full-trust desktop package is low', () => {
  const r = new MsixRenderer();
  const p = msixParsed({
    capabilities: [
      { name: 'runFullTrust', restricted: true },
      { name: 'unvirtualizedResources', restricted: true },
      { name: 'internetClient' },
    ],
    applications: [{ id: 'App', entryPoint: 'Windows.FullTrustApplication', extensions: [
      { category: 'windows.appExecutionAlias', aliases: ['wt.exe'] },
      { category: 'windows.startupTask', enabled: false },
    ] }],
  });
  assert.equal(tierOf(r._assess(p)), 'low');
});

test('msix: full trust that also starts at sign-in is medium', () => {
  const r = new MsixRenderer();
  const p = msixParsed({
    capabilities: [{ name: 'runFullTrust', restricted: true }],
    applications: [{ id: 'App', entryPoint: 'Windows.FullTrustApplication', extensions: [
      { category: 'windows.startupTask', enabled: true, taskId: 'T' },
    ] }],
  });
  assert.equal(tierOf(r._assess(p)), 'medium');
});

test('msix: a hijacked command alias plus an elevation capability is high', () => {
  const r = new MsixRenderer();
  const p = msixParsed({
    capabilities: [{ name: 'allowElevation', restricted: true }],
    applications: [{ id: 'App', extensions: [{ category: 'windows.appExecutionAlias', aliases: ['powershell.exe'] }] }],
  });
  assert.equal(tierOf(r._assess(p)), 'high');
});

test('msix: App Installer over plain HTTP from a throwaway host is high', () => {
  const r = new MsixRenderer();
  const p = msixParsed({
    containerKind: 'appinstaller', hasSignature: undefined,
    uri: 'http://updates.example.tk/a.appinstaller',
    mainPackage: { name: 'A', uri: 'http://updates.example.tk/a.msix' },
    updateSettings: { onLaunch: { showPrompt: false }, forceUpdateFromAnyVersion: true },
  });
  assert.equal(tierOf(r._assess(p)), 'high');
  const https = msixParsed({
    containerKind: 'appinstaller', hasSignature: undefined,
    uri: 'https://install.example.org/a.appinstaller',
    mainPackage: { name: 'A', uri: 'https://install.example.org/a.msix' },
    updateSettings: { onLaunch: { showPrompt: false } },
  });
  assert.equal(tierOf(r._assess(https)), 'low');
});

// A degenerate PKCS#7 holding a CA certificate and the leaf it issued
// (CA first). Generated for this test; not anyone's real signature.
const CHAIN_P7B = Buffer.from([
  'MIIDkwYJKoZIhvcNAQcCoIIDhDCCA4ACAQExADALBgkqhkiG9w0BBwGgggNoMIIBvzCCAWWg',
  'AwIBAgIUL97iemHm0yHMC8YOW2ioxMiUVQowCgYIKoZIzj0EAwIwNTETMBEGA1UECgwKTG91',
  'cGUgVGVzdDEeMBwGA1UEAwwVTG91cGUgVGVzdCBTaWduaW5nIENBMB4XDTI2MTIwMTE3NTYz',
  'NVoXDTM2MTEyODE3NTYzNVowNTETMBEGA1UECgwKTG91cGUgVGVzdDEeMBwGA1UEAwwVTG91',
  'cGUgVGVzdCBTaWduaW5nIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGHV54NrY+YRe',
  '6XqmB0K08Qd/atqE7qUxadbJttPOLbg1rFQxV5j1CEK2azfC07vXwZgFNpnuoauGz43PKRwx',
  'Z6NTMFEwHQYDVR0OBBYEFH8AIRSYKtpVHO4THPUxW88nNQx5MB8GA1UdIwQYMBaAFH8AIRSY',
  'KtpVHO4THPUxW88nNQx5MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgCebH',
  'd7EgcKJLjYJDJ5T5WMfh3mEEa7pwLlVbFMxhlGMCIQCf1G9RoVS9HwNm2Z4jjCSbE9Xp7i9g',
  'w+1mxqDD1AwLBjCCAaEwggFIoAMCAQICFGlOt/54rO965U1k58BGU9qTqgmwMAoGCCqGSM49',
  'BAMCMDUxEzARBgNVBAoMCkxvdXBlIFRlc3QxHjAcBgNVBAMMFUxvdXBlIFRlc3QgU2lnbmlu',
  'ZyBDQTAeFw0yNjEyMDExNzU2MzVaFw0zNjExMjgxNzU2MzVaMCkxEDAOBgNVBAoMB0NvbnRv',
  'c28xFTATBgNVBAMMDENvbnRvc28gRGVtbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABOTM',
  '/FzGSIzqOeSdt7YMmj08gPoQe0RvftgF8gM1NsyCimU/emmfQ9h8EFXzYahXVNK45up5Skdk',
  'jVGaFDmO3kSjQjBAMB0GA1UdDgQWBBSwcIggF2vYVqF0lTaIrqd27ZfHLzAfBgNVHSMEGDAW',
  'gBR/ACEUmCraVRzuExz1MVvPJzUMeTAKBggqhkjOPQQDAgNHADBEAiAGDwhlKko0yQZLoMnz',
  'GWWzUaIcqDavht5PWm2FQJiRHAIgZRfL6JdU16VMS5DFqgwku9HETSwNDoGfXmLBCwwsMTkx',
  'AA==',
].join(''), 'base64');

test('msix: the p7x signer is the end-entity certificate, not the first CN in the DER', () => {
  const r = new MsixRenderer();
  const p7x = new Uint8Array(4 + CHAIN_P7B.length);
  p7x.set([0x50, 0x4B, 0x43, 0x58]);
  p7x.set(CHAIN_P7B, 4);
  const sig = r._parseP7x(p7x);
  assert.equal(sig.signerCN, 'Contoso Demo');
  assert.equal(sig.signerO, 'Contoso');
  const risks = r._assess(msixParsed({ signature: sig, publisherDN: { cn: 'Contoso Demo' } }));
  assert.ok(!risks.some(x => /does not match/.test(x.msg)));
});

test('msix: SpcSipInfo (1.3.6.1.4.1.311.2.1.30) marks a real Appx signature', () => {
  const r = new MsixRenderer();
  const oid = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x1e];
  assert.equal(r._parseP7x(Uint8Array.from([0x50, 0x4B, 0x43, 0x58, 0x30, 0x00, ...oid])).hasAppxSipInfo, true);
  assert.equal(r._parseP7x(Uint8Array.from([0x50, 0x4B, 0x43, 0x58, 0x30, 0x00])).hasAppxSipInfo, false);
});

// ── ClickOnce ─────────────────────────────────────────────────────────────

test('clickonce: FullTrust over HTTPS is low; over HTTP medium', () => {
  const r = new ClickOnceRenderer();
  const p = (cb) => ({
    deployment: { codebase: cb, install: true },
    trust: { fullTrust: true },
    signature: { hasSignature: true },
    dependentAssemblies: [],
  });
  assert.equal(tierOf(r._assess(p('https://apps.example.org/a.application'))), 'low');
  assert.equal(tierOf(r._assess(p('http://intranet-server/a.application'))), 'medium');
  // An unsigned manifest is shown, not counted: how it was published.
  const unsigned = Object.assign(p('https://apps.example.org/a.application'), { signature: { hasSignature: false } });
  const risks = r._assess(unsigned);
  assert.ok(risks.some(x => /unsigned/.test(x.msg)));
  assert.equal(tierOf(risks), 'low');
});

test('clickonce: the AppDomainManager-injection chain is critical, with its row', () => {
  const r = new ClickOnceRenderer();
  const risks = r._assess({
    deployment: { codebase: 'https://words-abc.trycloudflare.com/a.application', install: true },
    trust: { fullTrust: true },
    appDomainManager: { assembly: 'Payload, Version=1.0.0.0', type: 'Payload.Manager' },
    signature: { hasSignature: false },
    dependentAssemblies: [],
  });
  assert.equal(tierOf(risks), 'critical');
  assert.ok(risks.some(x => x.sev === 'critical' && /AppDomainManager/.test(x.msg)));
});

test('clickonce: an AppDomainManager hook on a publisher host is medium', () => {
  const r = new ClickOnceRenderer();
  const risks = r._assess({
    deployment: { codebase: 'https://apps.example.org/a.application' },
    trust: { fullTrust: true },
    appDomainManager: { assembly: 'Plugin', type: 'Plugin.Manager' },
    signature: { hasSignature: true },
    dependentAssemblies: [],
  });
  assert.equal(tierOf(risks), 'medium');
});

// ── Every tier is explained ───────────────────────────────────────────────

test('evidence tiers never exceed the most severe row (so a row explains them)', async () => {
  for (const rel of [
    'examples/browser-extensions/ublock-example.xpi',
    'examples/browser-extensions/benign-firefox.xpi',
    'examples/browser-extensions/suspicious-chrome.crx',
  ]) {
    const f = await new BrowserExtRenderer().analyzeForSecurity(fixture(rel), path.basename(rel));
    const top = Math.max(1, ...f.externalRefs.map(r => RANK[r.severity] || 0));
    assert.ok(RANK[f.risk] <= top, rel);
  }
});
