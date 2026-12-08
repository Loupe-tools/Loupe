'use strict';
// ════════════════════════════════════════════════════════════════════════════
// url-sibling-backfill.test.js — coverage for `emitUrlSiblings` (src/constants.js).
//
// Background: the IOC-extract core (src/ioc-extract.js) runs in both the
// main bundle and the IOC-extract worker bundle. To keep the worker
// self-contained it stays tldts-free, which means URL rows it produces
// arrive without the auto-derived `IOC.DOMAIN` / `IOC.IP` (raw literal) /
// `IOC.PATTERN` (punycode / abuse-suffix) siblings that `pushIOC`
// normally produces. `emitUrlSiblings` was factored out of `pushIOC` so
// the host-side backfill (`App._backfillUrlSiblings` in app-load.js) can
// retroactively derive the same siblings from URL rows produced by the
// worker.
//
// Tests below load vendored `tldts` alongside `src/constants.js` so the
// sibling derivation actually runs; without tldts the helper is a no-op
// by design (defensive bail in `_parseUrlHost`).
// ════════════════════════════════════════════════════════════════════════════

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules, host } = require('../helpers/load-bundle.js');

// tldts first (establishes the global), then constants (reads it via
// `typeof tldts !== 'undefined'`). The exposed globals the tests use are
// all top-level `const`s or `function`s in those files.
const ctx = loadModules(
  ['vendor/tldts.min.js', 'src/constants.js'],
  { expose: ['emitUrlSiblings', 'pushIOC', 'IOC', 'tldts', '_parseUrlHost'] }
);
const { emitUrlSiblings, IOC } = ctx;

function newFindings() {
  return { interestingStrings: [] };
}

test('emitUrlSiblings: plain URL emits IOC.DOMAIN sibling', () => {
  const f = newFindings();
  emitUrlSiblings(f, 'https://example.com/a/b.php?a=1', 'interestingStrings');
  const rows = host(f.interestingStrings);
  const domains = rows.filter(r => r.type === IOC.DOMAIN).map(r => r.url);
  assert.ok(domains.includes('example.com'),
    `expected IOC.DOMAIN 'example.com', got: ${JSON.stringify(domains)}`);
});

test('emitUrlSiblings: subdomain URL emits registrable domain only', () => {
  const f = newFindings();
  emitUrlSiblings(f, 'https://a.b.c.example.co.uk/p', 'interestingStrings');
  const rows = host(f.interestingStrings);
  const domains = rows.filter(r => r.type === IOC.DOMAIN).map(r => r.url);
  // tldts resolves `example.co.uk` as the registrable domain (public-suffix
  // aware). This anchors that we rely on tldts's suffix list, not a naive
  // "last two labels" heuristic.
  assert.deepEqual(domains, ['example.co.uk']);
});

test('emitUrlSiblings: IP-literal URL emits IOC.IP, no IOC.DOMAIN', () => {
  const f = newFindings();
  emitUrlSiblings(f, 'http://198.51.100.7/payload.exe', 'interestingStrings');
  const rows = host(f.interestingStrings);
  const ips = rows.filter(r => r.type === IOC.IP).map(r => r.url);
  const domains = rows.filter(r => r.type === IOC.DOMAIN).map(r => r.url);
  assert.ok(ips.includes('198.51.100.7'),
    `expected IP sibling 198.51.100.7, got: ${JSON.stringify(ips)}`);
  assert.deepEqual(domains, [],
    `expected no IOC.DOMAIN for raw-IP URL, got: ${JSON.stringify(domains)}`);
});

test('emitUrlSiblings: duplicate sibling suppressed on re-emit', () => {
  const f = newFindings();
  emitUrlSiblings(f, 'https://example.com/a', 'interestingStrings');
  emitUrlSiblings(f, 'https://example.com/b', 'interestingStrings');
  emitUrlSiblings(f, 'https://example.com/c', 'interestingStrings');
  const rows = host(f.interestingStrings);
  const domains = rows.filter(r => r.type === IOC.DOMAIN && r.url === 'example.com');
  assert.equal(domains.length, 1,
    `expected a single IOC.DOMAIN for example.com across three URL pushes, got ${domains.length}`);
});

test('emitUrlSiblings: no findings or empty URL is a no-op', () => {
  // Contract: callers on the load hot path may pass synthesised rows
  // with whatever shape the worker returned — defensive bails matter.
  assert.doesNotThrow(() => emitUrlSiblings(null, 'https://example.com', 'interestingStrings'));
  const f = newFindings();
  assert.doesNotThrow(() => emitUrlSiblings(f, '', 'interestingStrings'));
  assert.doesNotThrow(() => emitUrlSiblings(f, null, 'interestingStrings'));
  assert.equal(host(f.interestingStrings).length, 0);
});

test('emitUrlSiblings: defaults bucket to interestingStrings when omitted', () => {
  const f = newFindings();
  emitUrlSiblings(f, 'https://example.com/a');
  const rows = host(f.interestingStrings);
  const domains = rows.filter(r => r.type === IOC.DOMAIN).map(r => r.url);
  assert.ok(domains.includes('example.com'));
});

test('emitUrlSiblings: routes into externalRefs bucket when requested', () => {
  const f = { externalRefs: [], interestingStrings: [] };
  emitUrlSiblings(f, 'https://example.com/a', 'externalRefs');
  const rows = host(f.externalRefs);
  const domains = rows.filter(r => r.type === IOC.DOMAIN).map(r => r.url);
  assert.deepEqual(domains, ['example.com']);
  assert.equal(host(f.interestingStrings).length, 0,
    'sibling must land in the requested bucket, not the default');
});

test('emitUrlSiblings: derived-from-URL note present on DOMAIN sibling', () => {
  // The sidebar and export consumers filter on `note` to distinguish
  // derived siblings from domain IOCs pushed directly by renderers.
  const f = newFindings();
  emitUrlSiblings(f, 'https://example.com/a');
  const rows = host(f.interestingStrings);
  const dom = rows.find(r => r.type === IOC.DOMAIN && r.url === 'example.com');
  assert.ok(dom, 'IOC.DOMAIN entry must be present');
  assert.equal(dom.note, 'derived from URL');
});

test('pushIOC: a UNC path names its server', () => {
  const f = {};
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\fileserver.example.com\\share\\documents' });
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\203.0.113.7@SSL\\DavWWWRoot\\x.lnk' });
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\FILESRV\\c$' });
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\?\\C:\\Windows\\x' });
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\.\\pipe\\x' });
  const rows = host(f.interestingStrings.filter(r => r.type !== ctx.IOC.UNC_PATH).map(r => r.type + ' ' + r.url));
  assert.deepEqual(rows.sort(), ['Domain example.com', 'Hostname FILESRV', 'Hostname fileserver.example.com', 'IP Address 203.0.113.7']);
  // Hostile: a name of 100,000 characters is no server, and no hang.
  const g = {};
  const t0 = Date.now();
  ctx.pushIOC(g, { type: ctx.IOC.UNC_PATH, value: '\\\\' + 'a.'.repeat(50000) + '\\x' });
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(g.interestingStrings.filter(r => r.type === ctx.IOC.HOSTNAME).length, 0);
});

test('pushIOC: a UNC path\'s server in its long form, as an IPv6 name, and its numbers as written', () => {
  const rows = (v) => {
    const f = {};
    ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: v });
    return host(f.interestingStrings.filter(r => r.type !== ctx.IOC.UNC_PATH).map(r => r.type + ' ' + r.url)).sort();
  };
  assert.deepEqual(rows('\\\\?\\UNC\\files.example.com\\share\\i.ico'), ['Domain example.com', 'Hostname files.example.com']);
  assert.deepEqual(rows('//?/UNC/files.example.com/s'), ['Domain example.com', 'Hostname files.example.com']);
  // An IPv6 address spelled as a name, or in brackets: the address, no domain.
  assert.deepEqual(rows('\\\\fe80--1.ipv6-literal.net\\share'), ['IP Address fe80::1']);
  assert.deepEqual(rows('\\\\2001-db8--5s4.ipv6-literal.net\\share'), ['IP Address 2001:db8::5']);
  assert.deepEqual(rows('\\\\[fe80::1]\\share'), ['IP Address fe80::1']);
  assert.ok(!rows('\\\\zz--1.ipv6-literal.net\\s').some(r => r.startsWith('IP')));
  // Leading zeros: resolvers read them differently, so no address is
  // worked out; the server as written, with a note saying so.
  assert.deepEqual(rows('\\\\192.168.001.010\\s\\i.ico'), ['Hostname 192.168.001.010']);
  assert.deepEqual(rows('\\\\010.0.0.08\\s'), ['Hostname 010.0.0.08']);
  const f = {};
  ctx.pushIOC(f, { type: ctx.IOC.UNC_PATH, value: '\\\\192.168.001.010\\s' });
  assert.match(f.interestingStrings.find(r => r.type === ctx.IOC.HOSTNAME).note, /leading zeros, which resolvers read differently/);
  assert.ok(!f.interestingStrings.some(r => r.type === ctx.IOC.IP), 'no computed address');
  assert.deepEqual(rows('\\\\192.168.1.10\\s'), ['IP Address 192.168.1.10']);
  // Left as they are: one number, a NetBIOS name with `_`.
  assert.deepEqual(rows('\\\\0x7f000001\\s'), ['Hostname 0x7f000001']);
  assert.deepEqual(rows('\\\\EVIL_SRV\\share'), []);
});
