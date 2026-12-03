'use strict';
// node-archive-budget.test.js — each file the Node build analyses has its
// own archive budget (PARSER_LIMITS.MAX_AGGREGATE_*: 50 000 entries). A
// server that has analysed large archives still lists every entry of the
// next one (src/app/app-inner-scan.js, `_innerAnalyze`).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { classFile, jar } = require('../helpers/java-class-builder.js');

const BUNDLE = path.join(__dirname, '..', '..', 'dist', 'loupe-mcp.js');

test('two large archives in one server: the second is listed whole', async () => {
  assert.ok(fs.existsSync(BUNDLE), 'dist/loupe-mcp.js is missing: python3 scripts/build.py --node');
  const L = require(BUNDLE);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-budget-'));
  const roots = L.LoupeFiles.makeRoots([tmp]);
  const an = L.LoupeAnalyser.create({ timeoutMs: 60000, memoryMb: 512 });
  try {
    const big = (tag) => {
      const entries = [];
      for (let i = 0; i < 26000; i++) entries.push([`assets/${tag}/f${i}.txt`, '']);
      return jar([...entries, ['a/Main.class', classFile({ name: 'a/Main', methods: [] })]]);
    };
    const open = async (name) => {
      const file = path.join(tmp, name + '.jar');
      fs.writeFileSync(file, big(name));
      return (await an.open(L.LoupeFiles.locate(roots, file), { roots })).entry.report.root;
    };
    await open('one');
    const root = await open('two');
    const fields = (root.facts.find(g => g.key === 'jar') || {}).fields || [];
    assert.equal((fields.find(f => f.key === 'Entries') || {}).value, 26002);
  } finally {
    await an.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
