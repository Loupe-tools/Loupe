'use strict';
// renderer-dispatch-factory.test.js — real factory handlers (not empty shims).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadModules } = require('../helpers/load-bundle.js');

const REPO = path.resolve(__dirname, '..', '..');
const factorySrc = fs.readFileSync(
  path.join(REPO, 'src/renderer-dispatch-factory.js'),
  'utf8',
);
const classNames = [...new Set(
  [...factorySrc.matchAll(/Class:\s*(\w+)/g)].map(m => m[1]),
)];

function loadFactory(shims) {
  const merged = { ...shims };
  for (const name of classNames) {
    if (!merged[name]) {
      merged[name] = class {
        analyzeForSecurity() { return {}; }
        render() { return { _tag: name }; }
      };
    }
  }
  return loadModules(['src/renderer-dispatch-factory.js'], {
    shims: merged,
    expose: ['RendererDispatchFactory'],
  });
}

test('RendererDispatchFactory.build(): pptx awaits analyze then render', async () => {
  const order = [];
  const ctx = loadFactory({
    PptxRenderer: class {
      async analyzeForSecurity() { order.push('analyze'); return {}; }
      async render() { order.push('render'); return { _tag: 'pptx-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  assert.equal(typeof dispatch.pptx, 'function');
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  const file = { name: 'deck.pptx' };
  const buffer = new ArrayBuffer(4);
  const out = await dispatch.pptx.call(app, file, buffer);
  assert.deepEqual(order, ['analyze', 'render']);
  assert.equal(out.docEl._tag, 'pptx-doc');
  assert.ok(app.findings);
});

test('RendererDispatchFactory.build(): plist stamps augmentedBuffer to yaraBuffer', () => {
  const augmented = new Uint8Array([0x50, 0x4c, 0x49, 0x53]);
  const ctx = loadFactory({
    PlistRenderer: class {
      analyzeForSecurity() { return { augmentedBuffer: augmented }; }
      render() { return { _tag: 'plist-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  const file = { name: 'prefs.plist' };
  const buffer = new ArrayBuffer(8);
  dispatch.plist.call(app, file, buffer);
  assert.equal(app.currentResult.yaraBuffer, augmented);
});

test('RendererDispatchFactory.build(): pkg awaits analyze/render and wires inner listener', async () => {
  const order = [];
  let wired = null;
  const ctx = loadFactory({
    PkgRenderer: class {
      async analyzeForSecurity() { order.push('analyze'); return {}; }
      async render() { order.push('render'); return { _tag: 'pkg-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener(el, name) { wired = { el, name }; },
  };
  const file = { name: 'installer.pkg' };
  const buffer = new ArrayBuffer(4);
  const out = await dispatch.pkg.call(app, file, buffer);
  assert.deepEqual(order, ['analyze', 'render']);
  assert.equal(out.docEl._tag, 'pkg-doc');
  assert.deepEqual(wired, { el: out.docEl, name: 'installer.pkg' });
});

test('RendererDispatchFactory._makeHandler: pinYaraRaw stamps yaraBuffer', () => {
  const ctx = loadFactory({});
  const handler = ctx.RendererDispatchFactory._makeHandler({
    Class: class {
      analyzeForSecurity() { return {}; }
      render() { return { _tag: 'raw-yara' }; }
    },
    pinYaraRaw: true,
  });
  const buffer = new ArrayBuffer(16);
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  handler.call(app, { name: 'capture.pcap' }, buffer);
  assert.equal(app.currentResult.yaraBuffer, buffer);
});

test('RendererDispatchFactory.build(): msg uses buffer-only analyze/render and wires inner', async () => {
  const analyzeArgs = [];
  const renderArgs = [];
  let wired = null;
  const ctx = loadFactory({
    MsgRenderer: class {
      analyzeForSecurity(...args) { analyzeArgs.push(args); return {}; }
      render(...args) { renderArgs.push(args); return { _tag: 'msg-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const buffer = new ArrayBuffer(8);
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener(el, name) { wired = { el, name }; },
  };
  const out = await dispatch.msg.call(app, { name: 'mail.msg' }, buffer);
  assert.equal(analyzeArgs.length, 1);
  assert.deepEqual(analyzeArgs[0], [buffer]);
  assert.equal(renderArgs.length, 1);
  assert.deepEqual(renderArgs[0], [buffer]);
  assert.equal(out.docEl._tag, 'msg-doc');
  assert.deepEqual(wired, { el: out.docEl, name: 'mail.msg' });
});

test('RendererDispatchFactory.build(): doc awaits buffer-only analyze', async () => {
  const order = [];
  const analyzeArgs = [];
  const ctx = loadFactory({
    DocBinaryRenderer: class {
      async analyzeForSecurity(...args) {
        order.push('analyze');
        analyzeArgs.push(args);
        return {};
      }
      render(...args) {
        order.push('render');
        return { _tag: 'doc-doc', args };
      }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const buffer = new ArrayBuffer(4);
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  const out = await dispatch.doc.call(app, { name: 'legacy.doc' }, buffer);
  assert.deepEqual(order, ['analyze', 'render']);
  assert.deepEqual(analyzeArgs[0], [buffer]);
  assert.equal(out.docEl._tag, 'doc-doc');
});

test('RendererDispatchFactory.build(): lnk sync handler uses buffer-only args', async () => {
  const analyzeArgs = [];
  const renderArgs = [];
  const ctx = loadFactory({
    LnkRenderer: class {
      analyzeForSecurity(...args) { analyzeArgs.push(args); return {}; }
      render(...args) { renderArgs.push(args); return { _tag: 'lnk-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const buffer = new ArrayBuffer(4);
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  const out = await dispatch.lnk.call(app, { name: 'shortcut.lnk' }, buffer);
  assert.equal(out.docEl._tag, 'lnk-doc');
  assert.deepEqual(analyzeArgs[0], [buffer]);
  assert.deepEqual(renderArgs[0], [buffer]);
});

test('RendererDispatchFactory.build(): scpt augmentedYara stamps findings.augmentedBuffer', () => {
  const augmented = new Uint8Array([0x46, 0x4f, 0x41, 0x53]);
  const ctx = loadFactory({
    OsascriptRenderer: class {
      analyzeForSecurity() { return { augmentedBuffer: augmented }; }
      render() { return { _tag: 'scpt-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener() {},
  };
  dispatch.scpt.call(app, { name: 'mal.scpt' }, new ArrayBuffer(4));
  assert.equal(app.currentResult.yaraBuffer, augmented);
});

test('RendererDispatchFactory.build(): eml awaits analyze and wires inner listener', async () => {
  const order = [];
  let wired = null;
  const ctx = loadFactory({
    EmlRenderer: class {
      async analyzeForSecurity(_buf, name) {
        order.push(`analyze:${name}`);
        return {};
      }
      render() { order.push('render'); return { _tag: 'eml-doc' }; }
    },
  });
  const dispatch = ctx.RendererDispatchFactory.build();
  const app = {
    findings: null,
    currentResult: { yaraBuffer: null },
    _wireInnerFileListener(el, name) { wired = { el, name }; },
  };
  const file = { name: 'phish.eml' };
  const out = await dispatch.eml.call(app, file, new ArrayBuffer(4));
  assert.deepEqual(order, ['analyze:phish.eml', 'render']);
  assert.equal(out.docEl._tag, 'eml-doc');
  assert.deepEqual(wired, { el: out.docEl, name: 'phish.eml' });
});
// A renderer that builds findings.augmentedBuffer (its YARA input) must be
// dispatched with augmentedYara: true, or YARA silently scans the raw
// bytes instead (the npm hook-script rules were dead this way).
test('renderers that build an augmented YARA buffer have it hoisted', () => {
  const classFile = {};
  for (const f of fs.readdirSync(path.join(REPO, 'src/renderers'))) {
    const src = fs.readFileSync(path.join(REPO, 'src/renderers', f), 'utf8');
    const m = src.match(/^class (\w+)/m);
    if (m) classFile[m[1]] = src;
  }
  const missing = [];
  for (const m of factorySrc.matchAll(/\{\s*id:\s*'(\w+)',\s*Class:\s*(\w+)([^}]*)\}/g)) {
    const [, id, cls, opts] = m;
    const src = classFile[cls] || '';
    if (/augmentedBuffer\s*=/.test(src) && !/augmentedYara:\s*true/.test(opts)) missing.push(`${id} (${cls})`);
  }
  assert.deepEqual(missing, []);
});
