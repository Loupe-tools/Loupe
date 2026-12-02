'use strict';
// csv-formula-injection.test.js — `CsvRenderer.analyzeForSecurity`
// (CWE-1236). A CSV is rated for the cells a spreadsheet would run as
// formulas, read cell by cell: a weaponised formula is critical, any other
// formula medium, and numbers, phone numbers, dashes, `--flags` and
// `@handles` are not formulas at all.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { CsvRenderer } = loadModules(['src/constants.js', 'src/renderers/csv-renderer.js'], { expose: ['CsvRenderer'] });

test('formula injection: a weaponised cell, not numbers or dashes', () => {
  const tier = (text) => new CsvRenderer().analyzeForSecurity(text).risk;
  assert.equal(tier("name,amount\nalice,10\n=cmd|'/c powershell -enc aQBlAHgA'!A1,20\n"), 'critical');
  assert.equal(tier('a,b\n1,"-2+3+cmd|\' /C calc\'!A0"\n'), 'critical');
  assert.equal(tier('a\tb\n1\t=HYPERLINK("http://payload.invalid","x")\n'), 'critical');
  assert.equal(tier('a,b\n1,=SUM(A1:A2)\n'), 'medium');
  // The payload's own `|` outnumbers the delimiter (one column, or few).
  assert.equal(tier("=cmd|'/c calc'!A1\n"), 'critical');
  assert.equal(tier("name\n=cmd|'/c powershell -enc aQB'!A1\n"), 'critical');
  assert.equal(tier("a,b\n=cmd|'/c calc'!A1|x|y,1\n"), 'critical');
  // Rows of padding do not hide it.
  assert.equal(tier('a,b\n' + '1,2\n'.repeat(6000) + "=cmd|'/c calc'!A1,1\n"), 'critical');
  // Numbers, phone numbers, placeholders, arguments, handles, arrows.
  assert.equal(tier('date,delta,phone\n2024-01-01,-5,+44 20 7946 0958\n2024-01-02,+3.5,-\n2024-01-03,-1+2,--\n'), 'low');
  assert.equal(tier('ts,proc,args\n1,chrome.exe,--user-data-dir=C:\\x\n2,x,@alice\n3,y,==> next\n'), 'low');
  // A command line in one cell does not make a number in another a payload.
  assert.equal(tier('ts,delta,cmd\n1,-1,powershell.exe -nop -w hidden\n'), 'low');
});
