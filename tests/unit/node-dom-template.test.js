'use strict';
// node-dom-template.test.js — the Node build's DOM (src/node/dom.js) keeps
// an HTML <template>'s children out of the document's tree, as a browser
// does (they are the template's `content`): querySelectorAll and
// textContent do not see them, so a page's links and text read the same in
// Node as in the page (uBlock Origin's document-blocked.html keeps an
// anchor in a template).

const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModules } = require('../helpers/load-bundle.js');

const { NodeDom } = loadModules(['src/node/html-entities.js', 'src/node/dom.js'], { expose: ['NodeDom'] });

test('a template\'s children are not in the document tree', () => {
  const doc = new NodeDom.DOMParser().parseFromString(
    '<p>shown <a href="https://example.com/a">a</a></p><template><a href="asset-viewer.html?url=">t</a><b>hidden</b></template>', 'text/html');
  const hrefs = Array.from(doc.querySelectorAll('*'), e => e.getAttribute('href')).filter(Boolean);
  assert.deepEqual(hrefs, ['https://example.com/a']);
  assert.equal(doc.body.textContent, 'shown a');
  assert.equal(doc.getElementsByTagName('b').length, 0);
  // The template itself is in the tree, and its markup still serialises.
  assert.equal(doc.querySelectorAll('template').length, 1);
  assert.match(doc.body.innerHTML, /<template><a href="asset-viewer.html\?url=">t<\/a><b>hidden<\/b><\/template>/);
});

test('XML has no templates: a <template> element there is an ordinary element', () => {
  const doc = new NodeDom.DOMParser().parseFromString('<r><template><x>1</x></template></r>', 'application/xml');
  assert.equal(doc.getElementsByTagName('x').length, 1);
  assert.equal(doc.documentElement.textContent, '1');
});
