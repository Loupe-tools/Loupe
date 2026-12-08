'use strict';
// ════════════════════════════════════════════════════════════════════════════
// gen-big-csv.js — a large CSV of event-log shape, the same every time.
//
// 520,000 rows and 66,089,473 bytes from a fixed linear congruential
// sequence: Timestamp, Host, User, EventID, Process, CommandLine,
// SourceIP. `EventID=4688 AND Host:host12` matches 3,381 of its rows.
// Used by tests/unit/node-mcp-rows.test.js; `node gen-big-csv.js FILE`
// writes one.
// ════════════════════════════════════════════════════════════════════════════

const fs = require('node:fs');

const ROWS = 520000;
const BYTES = 66089473;

// Writes the CSV to `file` (in pieces of 20,000 rows) unless a file of its
// size is already there. Returns `file`.
function genBigCsv(file) {
  if (fs.existsSync(file) && fs.statSync(file).size === BYTES) return file;
  const w = fs.openSync(file, 'w');
  try {
    fs.writeSync(w, 'Timestamp,Host,User,EventID,Process,CommandLine,SourceIP\n');
    let s = 0x1234567;
    const rnd = () => (s = (s * 1103515245 + 12345) & 0x7fffffff);
    let buf = [];
    for (let i = 0; i < ROWS; i++) {
      buf.push(`2025-01-${String(1 + i % 28).padStart(2, '0')}T${String(i % 24).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}:00Z,`
        + `host${rnd() % 400},user${rnd() % 3000},${[4624, 4625, 4688, 7045, 1102][rnd() % 5]},C:\\Windows\\System32\\proc${rnd() % 900}.exe,`
        + `"proc${rnd() % 900}.exe -arg ${rnd()} --flag=${rnd() % 99}",10.${rnd() % 255}.${rnd() % 255}.${rnd() % 255}`);
      if (buf.length === 20000) { fs.writeSync(w, buf.join('\n') + '\n'); buf = []; }
    }
    if (buf.length) fs.writeSync(w, buf.join('\n') + '\n');
  } finally {
    fs.closeSync(w);
  }
  return file;
}

module.exports = { genBigCsv, ROWS, BYTES };
if (require.main === module) console.log(genBigCsv(process.argv[2] || 'big.csv'));
