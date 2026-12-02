'use strict';
// ooxml-rel-rating.test.js — `OoxmlRelScanner`: an OOXML relationship is
// rated by what it does with its target and where the target is. A link
// is listed; content pulled in from another host is the finding.

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { OoxmlRelScanner } = loadModules(['src/constants.js', 'src/security-analyzer.js'], { expose: ['OoxmlRelScanner'] });

const rate = (key, target) => OoxmlRelScanner._rate(key, OoxmlRelScanner._classifyTarget(target));

test('a hyperlink is listed, whatever it points to on the web', () => {
  assert.equal(rate('hyperlink', 'https://example.org/'), 'info');
  assert.equal(rate('hyperlink', 'http://example.org/report.docx'), 'info');
  assert.equal(rate('hyperlink', 'https://example.org/webdav/x'), 'info');
  assert.equal(rate('hyperlink', 'mailto:someone@example.org'), 'info');
  assert.equal(rate('hyperlink', 'file:///C:/Users/a/notes.txt'), 'info');
  // Following it sends credentials to a file share; a handler runs a tool.
  assert.equal(rate('hyperlink', '\\\\198.51.100.7\\share\\a.docx'), 'medium');
  assert.equal(rate('hyperlink', 'file://198.51.100.7/share/a.docx'), 'medium');
  assert.equal(rate('hyperlink', 'ms-msdt:/id PCWDiagnostic /skip force'), 'high');
  assert.equal(rate('hyperlink', 'search-ms:query=x&crumb=location:\\\\198.51.100.7\\s'), 'high');
});

test('content pulled in from another host is high; from the author\'s disk it is listed', () => {
  for (const key of ['attachedtemplate', 'oleobject', 'subdocument', 'frame', 'package']) {
    assert.equal(rate(key, 'https://payload.invalid/t.dotm'), 'high', key);
    assert.equal(rate(key, 'http://payload.invalid/x'), 'high', key);
    assert.equal(rate(key, '\\\\198.51.100.7\\share\\t.dotm'), 'high', key);
    assert.equal(rate(key, 'file://198.51.100.7/share/t.dotm'), 'high', key);
    assert.equal(rate(key, 'mhtml:http://payload.invalid/x!x-usc:http://payload.invalid/y'), 'high', key);
  }
  assert.equal(rate('attachedtemplate', 'file:///C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Templates\\Report.dotx'), 'info');
  assert.equal(rate('oleobject', 'file:///G:\\MISC\\table.xls'), 'low');
  assert.equal(rate('oleobject', 'Chart in Microsoft PowerPoint'), 'low');
});

test('a picture or clip from the web is low, from a file share high', () => {
  assert.equal(rate('image', 'https://example.org/logo.png'), 'low');
  assert.equal(rate('video', 'https://www.youtube.com/embed/x'), 'low');
  assert.equal(rate('image', 'file://localhost/Users/a/logo.jpg'), 'info');
  assert.equal(rate('image', '\\\\198.51.100.7\\s\\a.png'), 'high');
});

test('a workbook link: remote is medium, a path beside it is listed', () => {
  assert.equal(rate('externallinkpath', '../Downloads/budget.xlsx'), 'info');
  assert.equal(rate('externallinkpath', 'file:///C:\\Finance\\budget.xlsx'), 'info');
  assert.equal(rate('externallinkpath', 'https://example.org/budget.xlsx'), 'medium');
  assert.equal(rate('externallink', '\\\\fileserver\\finance\\budget.xlsx'), 'medium');
});

test('an unknown kind: remote is medium, a file share high', () => {
  assert.equal(rate('customthing', 'https://example.org/x'), 'medium');
  assert.equal(rate('customthing', '\\\\198.51.100.7\\s\\x'), 'high');
  assert.equal(rate('customthing', 'C:\\x'), 'info');
});
