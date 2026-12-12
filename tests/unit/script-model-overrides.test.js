'use strict';
// script-model-overrides.test.js — the two classes of the JavaScript
// evaluator (src/decoders/jscript-obfuscation.js) stay in step.
//
// `Vm` is the first evaluation: it holds none of the host model, and its
// result is the run's text, layers and counts. `ModelVm extends Vm` is the
// second: the host model, written as overrides of `Vm`'s methods. An
// override is a copy of the method with the model's lines in it, so a
// change to the method in `Vm` does not reach the copy by itself.
//
// This test holds, for every method `ModelVm` overrides, a hash of the
// text of `Vm`'s method as it was when the override was last brought in
// line. When it fails for a method: carry the change over to `ModelVm`'s
// method of the same name (or see that it does not apply there), then
// put the new hash in OVERRIDES (the failure message has it). A method
// newly overridden, or no longer, changes the list the same way.
//
// It also holds that `Vm` names nothing of the model: the switch, the
// world, a COM object's marks.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'decoders', 'jscript-obfuscation.js'), 'utf8').split('\n');

// The lines of a class written at two spaces, without its first and last.
function classBody(head) {
  const s = SRC.indexOf(head);
  assert.ok(s >= 0, head);
  const e = SRC.indexOf('  }', s + 1);
  return SRC.slice(s + 1, e);
}

// Its methods, by name: from the header at four spaces to the `    }`
// that closes it (or the one line of a method written on one).
function methods(lines) {
  const out = new Map();
  const head = /^ {4}(?:static |async |get |set )?\*?([A-Za-z_$][\w$]*)\(.*\{\s*(?:\/\/.*)?$/;
  const one = /^ {4}(?:static |async |get |set )?([A-Za-z_$][\w$]*)\(.*\) \{.*\}\s*$/;
  for (let i = 0; i < lines.length; i++) {
    const m1 = one.exec(lines[i]);
    const m = head.exec(lines[i]);
    if (m1 && !(m && !lines[i].trimEnd().endsWith('}'))) { out.set(m1[1], lines[i]); continue; }
    if (!m) continue;
    let j = i + 1;
    while (j < lines.length && lines[j] !== '    }') j++;
    out.set(m[1], lines.slice(i, j + 1).join('\n'));
    i = j;
  }
  return out;
}

const hash = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 12);

const VM = methods(classBody('  class Vm {'));
const MODEL = methods(classBody('  class ModelVm extends Vm {'));

// `Vm`'s method, as it was when `ModelVm`'s override of it was last
// brought in line.
const OVERRIDES = {
  assignAll: '8ebf206eae84',
  assignTo: 'ac69fe69147f',
  binop: '43d85c924419',
  branchUnknown: 'ae5345af37eb',
  call: '3d83ecf56087',
  convMaybe: '00b7884713f1',
  domValue: '58a8a4ae5ed8',
  endReturns: '03b22b9d4ee3',
  ev: '8fe6abaebdc7',
  ev0: '222a976fafa7',
  evAssign: 'e7354657aac9',
  evCall: '7da52dcbe456',
  evNary: '2de147bf84e1',
  evUnary: '438d8ff6daca',
  evUpdate: '6909fb03c5d2',
  exec: '1953ef4f855b',
  execForIn: '366d76cab82f',
  execTry: '14e1701a1b34',
  exprArms: 'd4dfce695dbd',
  getProp: 'b70d1c9c4baa',
  getVar: '454d3caaa9a4',
  hostCall: '5b62f0ac0215',
  hostGet: '9d4e72db4f4b',
  hostSet: '59209b3a3bff',
  installGlobals: '8dc6476c64f2',
  join: '6ff439e9f752',
  lose: '7ae1280cfdb3',
  makeFunctionFromStrings: '6bd3931822f3',
  method: '0a780204bd74',
  miss: 'b91a331082a4',
  newHost: '0f7f375d9cf1',
  partial: '4725238008b7',
  prim0: '7ea19651a66b',
  primMethod: '294fae38815e',
  same: 'ca95bc85a02e',
  setProp: 'a54864a4d1fe',
  stateOf: 'f11b190770ce',
  strReplace: '3c222303e103',
  streamCall: '3311031f1620',
  toPrim: '79200d4b78c8',
  touch: '6e0e169cb2c5',
  unsnap: 'd71e44272bb6',
};

test('every method ModelVm overrides is in line with Vm\'s as it is now', () => {
  const now = {};
  for (const name of MODEL.keys()) if (VM.has(name)) now[name] = hash(VM.get(name));
  const lines = Object.keys(now).sort().map(k => '  ' + k + ': \'' + now[k] + '\',').join('\n');
  for (const name of Object.keys(now)) {
    assert.equal(now[name], OVERRIDES[name], 'Vm.' + name + ' changed, or is newly overridden: bring ModelVm.' + name + ' in line, then record\n' + lines);
  }
  for (const name of Object.keys(OVERRIDES)) assert.ok(name in now, 'ModelVm no longer overrides ' + name + ': take it out of OVERRIDES');
  assert.ok(Object.keys(now).length > 20);
});

test('Vm names nothing of the host model', () => {
  const text = classBody('  class Vm {').join('\n');
  for (const re of [/\bMODEL\b/, /this\.world\b/, /\bcomKey\b/, /\bH_[A-Z]+\b/, /\.com\b/, /\bModelVm\b/, /\bhostCalls\b/, /\bprobing\b/]) assert.ok(!re.test(text), String(re));
  // (And the model has no constructor of its own: `Vm`'s makes it, and
  // `installGlobals` sets what the model adds first, `modelInit`.)
  assert.ok(!MODEL.has('constructor'));
  assert.ok(MODEL.has('modelInit') && /this\.modelInit\(\);/.test(MODEL.get('installGlobals')));
});

// The watcher of the first evaluation (`watch`) puts two functions on
// the evaluation's object and takes them off again by writing the
// class's back. It never deletes one: an object a property was deleted
// from is read more slowly from then on (the engine keeps it as a
// dictionary), and a first evaluation slower than `Vm` alone stops at
// its deadline where `Vm` alone would have ended.
test('the watcher of the first evaluation deletes nothing from the evaluation\'s object', () => {
  const s = SRC.indexOf('  function watch(vm) {');
  assert.ok(s >= 0);
  const e = SRC.indexOf('  }', s + 1);
  const body = SRC.slice(s, e + 1).join('\n');
  assert.ok(/vm\.newHost = newHost; vm\.hostGet = hostGet;/.test(body), 'the class\'s methods are written back');
  assert.ok(!/\bdelete\b/.test(body.replace(/\/\/.*$/gm, '')), 'watch deletes a property');
});
