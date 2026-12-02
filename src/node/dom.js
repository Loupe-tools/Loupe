'use strict';
// ════════════════════════════════════════════════════════════════════════════
// dom.js — a small DOM for the Node build (dist/loupe-mcp.js only).
//
// The analysers read XML (Office parts, manifests, property lists, SVG) and
// HTML (forms and text of a web page) through `DOMParser`, which Node does
// not have. This file is the part of a DOM they use, and nothing else:
//
//   • `new DOMParser().parseFromString(text, type)`: XML for the XML types,
//     a browser-shaped HTML document for `text/html`.
//   • Nodes: `nodeType`, `nodeName`, `childNodes`, siblings, `textContent`,
//     `getAttribute*`, `attributes`, `getElementsByTagName(NS)`,
//     `querySelector(All)` / `matches` / `closest` with a selector subset
//     (type, `*`, `#id`, `.class`, `[attr op value]`, `:scope`,
//     `:not()`, `:first-child`, `:last-child`, descendant and `>`),
//     `innerHTML` / `outerHTML`.
//   • `document`: enough for code that builds an element to escape a
//     string or keep a detached node (`createElement`, `createTextNode`, …).
//
// XML follows what a browser does with a document that is not well formed:
// parsing stops at the first error, what was read stays, and a
// `<parsererror>` element (XHTML namespace) is put first in the root, the
// check the analysers make. HTML follows the WHATWG tree builder where the
// analysers can tell (what is in <head> and what in <body>, raw text and
// RCDATA elements, character references, implied and auto-closed
// elements); it does not reconstruct formatting elements or foster-parent
// table text, which change neither the text nor the attributes read.
//
// Every walk is iterative: a hostile document nested a million levels deep
// costs time, not the stack.
//
// Needs NODE_HTML_ENTITIES (src/node/html-entities.js).
// ════════════════════════════════════════════════════════════════════════════

const NodeDom = (() => {
  const NS_HTML = 'http://www.w3.org/1999/xhtml';
  const NS_SVG = 'http://www.w3.org/2000/svg';
  const NS_MATH = 'http://www.w3.org/1998/Math/MathML';
  const NS_XML = 'http://www.w3.org/XML/1998/namespace';
  const NS_XMLNS = 'http://www.w3.org/2000/xmlns/';
  const ELEMENT = 1, ATTRIBUTE = 2, TEXT = 3, CDATA = 4, PI = 7, COMMENT = 8, DOCUMENT = 9, DOCTYPE = 10, FRAGMENT = 11;

  // ── Node lists ──────────────────────────────────────────────────────────

  function list(arr) {
    const a = arr || [];
    Object.defineProperty(a, 'item', { value: (i) => (a[i] === undefined ? null : a[i]), enumerable: false });
    return a;
  }

  // ── Nodes ───────────────────────────────────────────────────────────────

  class DomNode {
    constructor(type, doc) {
      this.nodeType = type;
      this.ownerDocument = doc || null;
      this.parentNode = null;
      this.childNodes = list([]);
    }
    get parentElement() { return this.parentNode && this.parentNode.nodeType === ELEMENT ? this.parentNode : null; }
    get firstChild() { return this.childNodes[0] || null; }
    get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
    get nextSibling() { return sibling(this, 1); }
    get previousSibling() { return sibling(this, -1); }
    get nodeValue() { return null; }
    set nodeValue(v) { /* no effect on elements and documents */ }
    hasChildNodes() { return this.childNodes.length > 0; }
    get textContent() { return collectText(this); }
    set textContent(v) {
      detachAll(this);
      const s = v === null || v === undefined ? '' : String(v);
      if (s) this.appendChild(new DomText(s, this.ownerDocument || this));
    }
    contains(other) {
      for (let n = other; n; n = n.parentNode) if (n === this) return true;
      return false;
    }
    appendChild(child) { return insert(this, child, null); }
    insertBefore(child, ref) { return insert(this, child, ref || null); }
    removeChild(child) {
      const i = this.childNodes.indexOf(child);
      if (i < 0) throw new Error('NotFoundError: not a child of this node');
      this.childNodes.splice(i, 1);
      child.parentNode = null;
      child._idx = -1;
      reindex(this, i);
      return child;
    }
    replaceChild(child, old) { this.insertBefore(child, old); this.removeChild(old); return old; }
    append(...nodes) { for (const n of nodes) this.appendChild(typeof n === 'string' ? new DomText(n, this.ownerDocument || this) : n); }
    prepend(...nodes) {
      const ref = this.firstChild;
      for (const n of nodes) this.insertBefore(typeof n === 'string' ? new DomText(n, this.ownerDocument || this) : n, ref);
    }
    replaceChildren(...nodes) { detachAll(this); this.append(...nodes); }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    cloneNode(deep) { return cloneNode(this, !!deep, this.ownerDocument); }
    getRootNode() { let n = this; while (n.parentNode) n = n.parentNode; return n; }
    addEventListener() {}
    removeEventListener() {}
    dispatchEvent() { return true; }
    normalize() {}
  }

  function sibling(node, d) {
    const p = node.parentNode;
    if (!p) return null;
    let i = node._idx;
    if (!(i >= 0) || p.childNodes[i] !== node) i = p.childNodes.indexOf(node);
    return p.childNodes[i + d] || null;
  }

  function reindex(parent, from) {
    const c = parent.childNodes;
    for (let i = from; i < c.length; i++) c[i]._idx = i;
  }

  function detachAll(node) {
    for (const c of node.childNodes) { c.parentNode = null; c._idx = -1; }
    node.childNodes.length = 0;
  }

  function insert(parent, child, ref) {
    if (child.nodeType === FRAGMENT) {
      const kids = child.childNodes.slice();
      for (const k of kids) insert(parent, k, ref);
      detachAll(child);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    const c = parent.childNodes;
    let at = c.length;
    if (ref) {
      at = c.indexOf(ref);
      if (at < 0) throw new Error('NotFoundError: reference is not a child');
    }
    c.splice(at, 0, child);
    child.parentNode = parent;
    if (parent.ownerDocument || parent.nodeType === DOCUMENT) child.ownerDocument = parent.nodeType === DOCUMENT ? parent : parent.ownerDocument;
    reindex(parent, at);
    return child;
  }

  // Descendants in document order, without recursion.
  // An HTML <template>'s children are its `content`, a fragment of its
  // own in a browser: not in the document's tree, so not found by
  // querySelectorAll / getElementsByTagName, and not in textContent.
  // `all` walks into them anyway (adopting a subtree).
  const inertTemplate = (n) => n.nodeType === ELEMENT && n.localName === 'template' && n.namespaceURI === NS_HTML
    && n.ownerDocument && n.ownerDocument._html;
  function* descendants(root, all) {
    const stack = [];
    if (all || !inertTemplate(root)) for (let i = root.childNodes.length - 1; i >= 0; i--) stack.push(root.childNodes[i]);
    while (stack.length) {
      const n = stack.pop();
      yield n;
      if (!all && inertTemplate(n)) continue;
      const c = n.childNodes;
      for (let i = c.length - 1; i >= 0; i--) stack.push(c[i]);
    }
  }

  function collectText(node) {
    if (node.nodeType === TEXT || node.nodeType === CDATA || node.nodeType === COMMENT || node.nodeType === PI) return node.data;
    if (node.nodeType === DOCUMENT || node.nodeType === DOCTYPE) return null;
    const parts = [];
    for (const n of descendants(node)) if (n.nodeType === TEXT || n.nodeType === CDATA) parts.push(n.data);
    return parts.join('');
  }

  class DomCharacterData extends DomNode {
    constructor(type, data, doc) { super(type, doc); this.data = String(data); }
    get nodeValue() { return this.data; }
    set nodeValue(v) { this.data = String(v); }
    get textContent() { return this.data; }
    set textContent(v) { this.data = String(v === null || v === undefined ? '' : v); }
    get length() { return this.data.length; }
    get wholeText() { return this.data; }
  }
  class DomText extends DomCharacterData {
    constructor(data, doc) { super(TEXT, data, doc); }
    get nodeName() { return '#text'; }
  }
  class DomCdata extends DomCharacterData {
    constructor(data, doc) { super(CDATA, data, doc); }
    get nodeName() { return '#cdata-section'; }
  }
  class DomComment extends DomCharacterData {
    constructor(data, doc) { super(COMMENT, data, doc); }
    get nodeName() { return '#comment'; }
  }
  class DomPI extends DomCharacterData {
    constructor(target, data, doc) { super(PI, data, doc); this.target = target; }
    get nodeName() { return this.target; }
  }
  class DomDoctype extends DomNode {
    constructor(name, publicId, systemId, doc) {
      super(DOCTYPE, doc);
      this.name = name; this.publicId = publicId || ''; this.systemId = systemId || '';
    }
    get nodeName() { return this.name; }
  }

  class DomAttr {
    constructor(qname, value, ns, owner) {
      this.name = qname;
      const c = qname.indexOf(':');
      this.prefix = ns && c > 0 ? qname.slice(0, c) : null;
      this.localName = ns && c > 0 ? qname.slice(c + 1) : qname;
      this.namespaceURI = ns || null;
      this.value = value;
      this.ownerElement = owner || null;
    }
    get nodeType() { return ATTRIBUTE; }
    get nodeName() { return this.name; }
    get nodeValue() { return this.value; }
    get textContent() { return this.value; }
    get specified() { return true; }
  }

  function attrList(el) {
    const a = list([]);
    Object.defineProperty(a, 'getNamedItem', { value: (n) => findAttr(el, n), enumerable: false });
    Object.defineProperty(a, 'getNamedItemNS', { value: (ns, l) => findAttrNS(el, ns, l), enumerable: false });
    return a;
  }

  const isHtmlEl = (el) => el.namespaceURI === NS_HTML && el.ownerDocument && el.ownerDocument._html;

  function findAttr(el, name) {
    const n = isHtmlEl(el) ? String(name).toLowerCase() : String(name);
    for (const a of el.attributes) if (a.name === n) return a;
    return null;
  }

  function findAttrNS(el, ns, local) {
    const want = ns === '' ? null : ns;
    for (const a of el.attributes) if (a.namespaceURI === want && a.localName === local) return a;
    return null;
  }

  class DomElement extends DomNode {
    constructor(qname, ns, doc) {
      super(ELEMENT, doc);
      this.namespaceURI = ns || null;
      const c = qname.indexOf(':');
      this.prefix = c > 0 ? qname.slice(0, c) : null;
      this.localName = c > 0 ? qname.slice(c + 1) : qname;
      this._qname = qname;
      this.attributes = attrList(this);
      this._props = null;
    }
    get tagName() { return isHtmlEl(this) ? this._qname.toUpperCase() : this._qname; }
    get nodeName() { return this.tagName; }
    get children() { return list(this.childNodes.filter(n => n.nodeType === ELEMENT)); }
    get childElementCount() { return this.children.length; }
    get firstElementChild() { return this.childNodes.find(n => n.nodeType === ELEMENT) || null; }
    get lastElementChild() {
      for (let i = this.childNodes.length - 1; i >= 0; i--) if (this.childNodes[i].nodeType === ELEMENT) return this.childNodes[i];
      return null;
    }
    get nextElementSibling() { let n = this.nextSibling; while (n && n.nodeType !== ELEMENT) n = n.nextSibling; return n; }
    get previousElementSibling() { let n = this.previousSibling; while (n && n.nodeType !== ELEMENT) n = n.previousSibling; return n; }
    getAttribute(name) { const a = findAttr(this, name); return a ? a.value : null; }
    getAttributeNS(ns, local) { const a = findAttrNS(this, ns, local); return a ? a.value : null; }
    getAttributeNode(name) { return findAttr(this, name); }
    hasAttribute(name) { return !!findAttr(this, name); }
    hasAttributeNS(ns, local) { return !!findAttrNS(this, ns, local); }
    hasAttributes() { return this.attributes.length > 0; }
    getAttributeNames() { return this.attributes.map(a => a.name); }
    setAttribute(name, value) {
      const n = isHtmlEl(this) ? String(name).toLowerCase() : String(name);
      const a = findAttr(this, n);
      if (a) a.value = String(value);
      else this.attributes.push(new DomAttr(n, String(value), null, this));
    }
    setAttributeNS(ns, qname, value) {
      const c = qname.indexOf(':');
      const local = c > 0 ? qname.slice(c + 1) : qname;
      const a = findAttrNS(this, ns, local);
      if (a) a.value = String(value);
      else this.attributes.push(new DomAttr(qname, String(value), ns || null, this));
    }
    removeAttribute(name) {
      const a = findAttr(this, name);
      if (a) this.attributes.splice(this.attributes.indexOf(a), 1);
    }
    toggleAttribute(name, force) {
      const has = this.hasAttribute(name);
      const want = force === undefined ? !has : !!force;
      if (want && !has) this.setAttribute(name, '');
      if (!want && has) this.removeAttribute(name);
      return want;
    }
    get id() { return this.getAttribute('id') || ''; }
    set id(v) { this.setAttribute('id', v); }
    get className() { return this.getAttribute('class') || ''; }
    set className(v) { this.setAttribute('class', v); }
    get classList() {
      const el = this;
      const get = () => (el.getAttribute('class') || '').split(/\s+/).filter(Boolean);
      const set = (xs) => el.setAttribute('class', xs.join(' '));
      return {
        contains: (c) => get().includes(c),
        add: (...cs) => { const xs = get(); for (const c of cs) if (!xs.includes(c)) xs.push(c); set(xs); },
        remove: (...cs) => set(get().filter(x => !cs.includes(x))),
        toggle: (c, force) => {
          const has = get().includes(c);
          const want = force === undefined ? !has : !!force;
          if (want && !has) set(get().concat([c]));
          if (!want && has) set(get().filter(x => x !== c));
          return want;
        },
        get length() { return get().length; },
        item: (i) => get()[i] || null,
        [Symbol.iterator]: () => get()[Symbol.iterator](),
      };
    }
    get style() {
      if (!this._props) this._props = {};
      if (!this._props.style) {
        const st = {};
        Object.defineProperty(st, 'setProperty', { value: (k, v) => { st[k] = v; }, enumerable: false });
        Object.defineProperty(st, 'removeProperty', { value: (k) => { delete st[k]; }, enumerable: false });
        Object.defineProperty(st, 'getPropertyValue', { value: (k) => st[k] || '', enumerable: false });
        this._props.style = st;
      }
      return this._props.style;
    }
    set style(v) { this.setAttribute('style', v); }
    get dataset() {
      if (!this._props) this._props = {};
      if (!this._props.dataset) this._props.dataset = {};
      return this._props.dataset;
    }
    get innerHTML() { return this.childNodes.map(c => serialize(c)).join(''); }
    set innerHTML(v) {
      detachAll(this);
      const doc = this.ownerDocument;
      if (doc && !doc._html) {
        const tmp = parseXml('<x>' + String(v) + '</x>', 'application/xml');
        const root = tmp.documentElement;
        if (root && !root.querySelector('parsererror')) for (const k of root.childNodes.slice()) this.appendChild(adopt(k, doc));
        return;
      }
      const frag = parseHtmlFragment(String(v == null ? '' : v), doc);
      for (const k of frag.slice()) this.appendChild(k);
    }
    get outerHTML() { return serialize(this); }
    get innerText() { return this.textContent; }
    set innerText(v) { this.textContent = v; }
    getElementsByTagName(name) { return byTagName(this, name); }
    getElementsByTagNameNS(ns, local) { return byTagNameNS(this, ns, local); }
    getElementsByClassName(cls) { return list(selectAll(this, '.' + String(cls).trim().split(/\s+/).join('.'))); }
    querySelector(sel) { return selectAll(this, sel, true)[0] || null; }
    querySelectorAll(sel) { return list(selectAll(this, sel, false)); }
    matches(sel) { return matchesList(parseSelector(sel), this, this); }
    closest(sel) {
      const s = parseSelector(sel);
      for (let n = this; n && n.nodeType === ELEMENT; n = n.parentNode) if (matchesList(s, n, n)) return n;
      return null;
    }
    getBoundingClientRect() { return { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 }; }
    getContext() { return null; }
    focus() {}
    blur() {}
    click() {}
    scrollIntoView() {}
    lookupNamespaceURI(prefix) {
      for (let n = this; n && n.nodeType === ELEMENT; n = n.parentNode) {
        for (const a of n.attributes) {
          if (prefix == null && a.name === 'xmlns') return a.value || null;
          if (prefix != null && a.name === 'xmlns:' + prefix) return a.value || null;
        }
      }
      return null;
    }
  }

  class DomFragment extends DomNode {
    constructor(doc) { super(FRAGMENT, doc); }
    get nodeName() { return '#document-fragment'; }
    get children() { return list(this.childNodes.filter(n => n.nodeType === ELEMENT)); }
    querySelector(sel) { return selectAll(this, sel, true)[0] || null; }
    querySelectorAll(sel) { return list(selectAll(this, sel, false)); }
  }

  class DomDocument extends DomNode {
    constructor(html, contentType) {
      super(DOCUMENT, null);
      this._html = !!html;
      this.contentType = contentType || (html ? 'text/html' : 'application/xml');
    }
    get nodeName() { return '#document'; }
    get documentElement() { return this.childNodes.find(n => n.nodeType === ELEMENT) || null; }
    get doctype() { return this.childNodes.find(n => n.nodeType === DOCTYPE) || null; }
    get body() {
      const r = this.documentElement;
      if (!r || !this._html) return null;
      return r.childNodes.find(n => n.nodeType === ELEMENT && n.namespaceURI === NS_HTML && (n.localName === 'body' || n.localName === 'frameset')) || null;
    }
    get head() {
      const r = this.documentElement;
      if (!r || !this._html) return null;
      return r.childNodes.find(n => n.nodeType === ELEMENT && n.namespaceURI === NS_HTML && n.localName === 'head') || null;
    }
    get title() {
      const t = this.querySelector('title');
      return t ? t.textContent.replace(/[\t\n\f\r ]+/g, ' ').trim() : '';
    }
    get children() { return list(this.childNodes.filter(n => n.nodeType === ELEMENT)); }
    get characterSet() { return 'UTF-8'; }
    get readyState() { return 'complete'; }
    createElement(name) {
      const n = String(name);
      return this._html ? new DomElement(n.toLowerCase(), NS_HTML, this) : new DomElement(n, null, this);
    }
    createElementNS(ns, qname) { return new DomElement(String(qname), ns || null, this); }
    createTextNode(s) { return new DomText(s, this); }
    createComment(s) { return new DomComment(s, this); }
    createCDATASection(s) { return new DomCdata(s, this); }
    createDocumentFragment() { return new DomFragment(this); }
    createProcessingInstruction(t, d) { return new DomPI(t, d, this); }
    getElementById(id) {
      for (const n of descendants(this)) if (n.nodeType === ELEMENT && n.getAttribute('id') === id) return n;
      return null;
    }
    getElementsByTagName(name) { return byTagName(this, name); }
    getElementsByTagNameNS(ns, local) { return byTagNameNS(this, ns, local); }
    getElementsByClassName(cls) { return list(selectAll(this, '.' + String(cls).trim().split(/\s+/).join('.'))); }
    querySelector(sel) { return selectAll(this, sel, true)[0] || null; }
    querySelectorAll(sel) { return list(selectAll(this, sel, false)); }
    importNode(node, deep) { return cloneNode(node, !!deep, this); }
    adoptNode(node) { return adopt(node, this); }
  }

  function adopt(node, doc) {
    if (node.parentNode) node.parentNode.removeChild(node);
    node.ownerDocument = doc;
    for (const n of descendants(node, true)) n.ownerDocument = doc;
    return node;
  }

  function cloneNode(node, deep, doc) {
    let copy;
    switch (node.nodeType) {
      case ELEMENT:
        copy = new DomElement(node._qname, node.namespaceURI, doc);
        for (const a of node.attributes) copy.attributes.push(new DomAttr(a.name, a.value, a.namespaceURI, copy));
        break;
      case TEXT: return new DomText(node.data, doc);
      case CDATA: return new DomCdata(node.data, doc);
      case COMMENT: return new DomComment(node.data, doc);
      case PI: return new DomPI(node.target, node.data, doc);
      case DOCTYPE: return new DomDoctype(node.name, node.publicId, node.systemId, doc);
      case FRAGMENT: copy = new DomFragment(doc); break;
      case DOCUMENT: copy = new DomDocument(node._html, node.contentType); break;
      default: return null;
    }
    if (deep) {
      // Iterative deep copy.
      const stack = [[node, copy]];
      while (stack.length) {
        const [src, dst] = stack.pop();
        for (const c of src.childNodes) {
          const cc = cloneNode(c, false, doc === undefined ? dst.ownerDocument : doc);
          if (!cc) continue;
          insert(dst, cc, null);
          if (c.childNodes.length) stack.push([c, cc]);
        }
      }
    }
    return copy;
  }

  function byTagName(root, name) {
    const out = [];
    const n = String(name);
    const lower = n.toLowerCase();
    for (const el of descendants(root)) {
      if (el.nodeType !== ELEMENT) continue;
      if (n === '*') { out.push(el); continue; }
      if (isHtmlEl(el) ? el._qname === lower : el._qname === n) out.push(el);
    }
    return list(out);
  }

  function byTagNameNS(root, ns, local) {
    const out = [];
    const want = ns === '' ? null : ns;
    for (const el of descendants(root)) {
      if (el.nodeType !== ELEMENT) continue;
      if (ns !== '*' && el.namespaceURI !== want) continue;
      if (local !== '*' && el.localName !== local) continue;
      out.push(el);
    }
    return list(out);
  }

  // ── Serialisation ───────────────────────────────────────────────────────

  const VOID = new Set(['area', 'base', 'basefont', 'bgsound', 'br', 'col', 'embed', 'frame', 'hr', 'img', 'input',
    'keygen', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const RAW_SERIAL = new Set(['style', 'script', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext']);

  // Text and attribute values, escaped as the HTML and XML serialisers
  // escape them. One function per context, so an attribute value can only
  // go through the one that escapes the quote.
  function escText(s) {
    return String(s).replace(/&/g, '&amp;').replace(/\u00A0/g, '&nbsp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function escAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/\u00A0/g, '&nbsp;').replace(/"/g, '&quot;');
  }

  function escXml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function escXmlAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;')
      .replace(/\t/g, '&#9;').replace(/\n/g, '&#10;').replace(/\r/g, '&#13;');
  }

  function serialize(root) {
    const out = [];
    const html = (n) => n.ownerDocument && n.ownerDocument._html;
    const stack = [{ n: root, open: true }];
    while (stack.length) {
      const fr = stack.pop();
      const n = fr.n;
      if (!fr.open) { out.push('</' + n._qname + '>'); continue; }
      switch (n.nodeType) {
        case TEXT: {
          const p = n.parentNode;
          const raw = p && p.nodeType === ELEMENT && html(p) && p.namespaceURI === NS_HTML && RAW_SERIAL.has(p.localName);
          out.push(raw ? n.data : (html(n) ? escText(n.data) : escXml(n.data)));
          break;
        }
        case CDATA: out.push('<![CDATA[' + n.data + ']]>'); break;
        case COMMENT: out.push('<!--' + n.data + '-->'); break;
        case PI: out.push('<?' + n.target + ' ' + n.data + '?>'); break;
        case DOCTYPE: out.push('<!DOCTYPE ' + n.name + '>'); break;
        case ELEMENT: {
          const h = html(n);
          let s = '<' + n._qname;
          for (const a of n.attributes) s += ' ' + a.name + '="' + (h ? escAttr(a.value) : escXmlAttr(a.value)) + '"';
          const isVoid = h && n.namespaceURI === NS_HTML && VOID.has(n.localName);
          if (!h && !n.childNodes.length) { out.push(s + '/>'); break; }
          out.push(s + '>');
          if (isVoid) break;
          stack.push({ n, open: false });
          for (let i = n.childNodes.length - 1; i >= 0; i--) stack.push({ n: n.childNodes[i], open: true });
          break;
        }
        case DOCUMENT: case FRAGMENT:
          for (let i = n.childNodes.length - 1; i >= 0; i--) stack.push({ n: n.childNodes[i], open: true });
          break;
        default: break;
      }
    }
    return out.join('');
  }

  // ── Character references ────────────────────────────────────────────────

  // Windows-1252 for the C1 range of a numeric reference, as browsers do.
  const C1 = {
    0x80: 0x20AC, 0x82: 0x201A, 0x83: 0x0192, 0x84: 0x201E, 0x85: 0x2026, 0x86: 0x2020, 0x87: 0x2021,
    0x88: 0x02C6, 0x89: 0x2030, 0x8A: 0x0160, 0x8B: 0x2039, 0x8C: 0x0152, 0x8E: 0x017D, 0x91: 0x2018,
    0x92: 0x2019, 0x93: 0x201C, 0x94: 0x201D, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014, 0x98: 0x02DC,
    0x99: 0x2122, 0x9A: 0x0161, 0x9B: 0x203A, 0x9C: 0x0153, 0x9E: 0x017E, 0x9F: 0x0178,
  };

  function codePointText(cp) {
    if (cp === 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return '\uFFFD';
    if (C1[cp]) return String.fromCodePoint(C1[cp]);
    return String.fromCodePoint(cp);
  }

  const ALNUM = /[A-Za-z0-9]/;
  let LONGEST_ENTITY = 0;

  // Decode character references in HTML text or an attribute value.
  function decodeHtmlRefs(s, inAttr) {
    if (s.indexOf('&') < 0) return s;
    const table = (typeof NODE_HTML_ENTITIES !== 'undefined') ? NODE_HTML_ENTITIES : {};
    if (!LONGEST_ENTITY) for (const k of Object.keys(table)) if (k.length > LONGEST_ENTITY) LONGEST_ENTITY = k.length;
    let out = '';
    let i = 0;
    for (;;) {
      const amp = s.indexOf('&', i);
      if (amp < 0) { out += s.slice(i); break; }
      out += s.slice(i, amp);
      i = amp + 1;
      if (s[i] === '#') {
        let j = i + 1;
        const hexa = s[j] === 'x' || s[j] === 'X';
        if (hexa) j++;
        const start = j;
        while (j < s.length && (hexa ? /[0-9A-Fa-f]/.test(s[j]) : /[0-9]/.test(s[j]))) j++;
        if (j === start) { out += '&'; continue; }
        const digits = s.slice(start, j).replace(/^0+(?=.)/, '');
        const cp = digits.length > 8 ? 0x110000 : parseInt(digits, hexa ? 16 : 10);
        if (s[j] === ';') j++;
        out += codePointText(cp);
        i = j;
        continue;
      }
      // Longest name in the table that matches here.
      let m = null;
      const head = s.slice(i, i + LONGEST_ENTITY);
      for (let n = head.length; n > 1; n--) {
        const key = head.slice(0, n);
        if (Object.prototype.hasOwnProperty.call(table, key)) { m = key; break; }
      }
      if (!m) { out += '&'; continue; }
      if (inAttr && m[m.length - 1] !== ';') {
        const next = s[i + m.length];
        if (next === '=' || (next && ALNUM.test(next))) { out += '&'; continue; }
      }
      out += table[m];
      i += m.length;
    }
    return out;
  }

  // ── XML ─────────────────────────────────────────────────────────────────

  const XML_PREDEF = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
  const NAME_START = /[A-Za-z_:\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u02FF\u0370-\u037D\u037F-\u1FFF\u200C-\u200D\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDBFF]/;
  const NAME_CHAR = /[A-Za-z0-9_:.\-\u00B7\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u037D\u037F-\u1FFF\u200C-\u200D\u203F-\u2040\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD\uD800-\uDFFF]/;
  const XML_WS = /[ \t\r\n]/;
  // Entity expansion: a document that expands past this is refused, as a
  // browser's parser refuses an entity bomb.
  const MAX_EXPANSION = 1 << 20;

  class XmlError extends Error {}

  function lineCol(text, pos) {
    let line = 1, col = 1;
    for (let i = 0; i < pos && i < text.length; i++) {
      if (text.charCodeAt(i) === 10) { line++; col = 1; } else col++;
    }
    return 'line ' + line + ' at column ' + col;
  }

  function parseXml(input, contentType) {
    const text = String(input).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
    const doc = new DomDocument(false, contentType);
    const entities = Object.create(null);
    let expanded = 0;
    let pos = 0;
    const n = text.length;
    const stack = []; // open elements
    const nsStack = [{ xml: NS_XML, xmlns: NS_XMLNS }];
    let rootSeen = false;
    let rootClosed = false;

    const fail = (msg, at) => { throw new XmlError('error on ' + lineCol(text, at === undefined ? pos : at) + ': ' + msg); };
    const cur = () => (stack.length ? stack[stack.length - 1] : doc);

    const readName = () => {
      const start = pos;
      if (pos >= n || !NAME_START.test(text[pos])) fail('StartTag: invalid element name');
      pos++;
      while (pos < n && NAME_CHAR.test(text[pos])) pos++;
      return text.slice(start, pos);
    };
    const skipWs = () => { while (pos < n && XML_WS.test(text[pos])) pos++; };

    const expandRefs = (raw, at, depth) => {
      if (raw.indexOf('&') < 0) return raw;
      let out = '';
      let i = 0;
      for (;;) {
        const a = raw.indexOf('&', i);
        if (a < 0) { out += raw.slice(i); break; }
        out += raw.slice(i, a);
        const semi = raw.indexOf(';', a);
        if (semi < 0) fail("EntityRef: expecting ';'", at + a);
        const ref = raw.slice(a + 1, semi);
        if (ref[0] === '#') {
          const hexa = ref[1] === 'x';
          const digits = ref.slice(hexa ? 2 : 1);
          if (!digits || !(hexa ? /^[0-9A-Fa-f]+$/ : /^[0-9]+$/).test(digits)) fail('CharRef: invalid decimal value', at + a);
          const cp = digits.length > 8 ? 0x110000 : parseInt(digits, hexa ? 16 : 10);
          const ok = cp === 0x9 || cp === 0xA || cp === 0xD || (cp >= 0x20 && cp <= 0xD7FF) || (cp >= 0xE000 && cp <= 0xFFFD) || (cp >= 0x10000 && cp <= 0x10FFFF);
          if (!ok) fail('xmlParseCharRef: invalid xmlChar value ' + cp, at + a);
          out += String.fromCodePoint(cp);
        } else if (Object.prototype.hasOwnProperty.call(XML_PREDEF, ref)) {
          out += XML_PREDEF[ref];
        } else if (Object.prototype.hasOwnProperty.call(entities, ref)) {
          if (depth > 8) fail('Detected an entity reference loop', at + a);
          const v = expandRefs(entities[ref], at + a, depth + 1);
          expanded += v.length;
          if (expanded > MAX_EXPANSION) fail('Maximum entity amplification factor exceeded', at + a);
          out += v;
        } else {
          fail("Entity '" + ref + "' not defined", at + a);
        }
        i = semi + 1;
      }
      return out;
    };

    const resolve = (prefix, at, isAttr) => {
      if (prefix === null) {
        if (isAttr) return null;
        for (let i = nsStack.length - 1; i >= 0; i--) if (Object.prototype.hasOwnProperty.call(nsStack[i], '')) return nsStack[i][''] || null;
        return null;
      }
      for (let i = nsStack.length - 1; i >= 0; i--) if (Object.prototype.hasOwnProperty.call(nsStack[i], prefix)) return nsStack[i][prefix];
      fail('Namespace prefix ' + prefix + ' is not defined', at);
      return null;
    };

    const addText = (s) => {
      if (!s) return;
      const p = cur();
      if (p === doc) {
        if (/[^ \t\r\n]/.test(s)) fail(rootClosed ? 'Extra content at the end of the document' : "Start tag expected, '<' not found");
        return;
      }
      const last = p.lastChild;
      if (last && last.nodeType === TEXT) last.data += s;
      else insert(p, new DomText(s, doc), null);
    };

    const parseDoctype = () => {
      // <!DOCTYPE name [ext id] [internal subset]>
      const at = pos;
      pos += 9;
      skipWs();
      const name = readName();
      let publicId = '', systemId = '';
      skipWs();
      const lit = () => {
        const q = text[pos];
        if (q !== '"' && q !== "'") fail('SystemLiteral " or \' expected');
        const end = text.indexOf(q, pos + 1);
        if (end < 0) fail('Unfinished SystemLiteral');
        const v = text.slice(pos + 1, end);
        pos = end + 1;
        skipWs();
        return v;
      };
      if (text.startsWith('PUBLIC', pos)) { pos += 6; skipWs(); publicId = lit(); if (text[pos] === '"' || text[pos] === "'") systemId = lit(); }
      else if (text.startsWith('SYSTEM', pos)) { pos += 6; skipWs(); systemId = lit(); }
      if (text[pos] === '[') {
        const end = findSubsetEnd(pos + 1);
        const subset = text.slice(pos + 1, end);
        // Internal general entities: <!ENTITY name "value">.
        const re = /<!ENTITY\s+([^\s%][^\s]*)\s+(?:"([^"]*)"|'([^']*)')\s*>/g;
        let m;
        while ((m = re.exec(subset)) !== null) {
          if (!Object.prototype.hasOwnProperty.call(entities, m[1])) entities[m[1]] = m[2] !== undefined ? m[2] : m[3];
        }
        pos = end + 1;
        skipWs();
      }
      if (text[pos] !== '>') fail('DOCTYPE improperly terminated', at);
      pos++;
      if (!stack.length && !rootSeen) insert(doc, new DomDoctype(name, publicId, systemId, doc), null);
    };

    const findSubsetEnd = (from) => {
      let i = from;
      while (i < n) {
        const c = text[i];
        if (c === ']') return i;
        if (c === '"' || c === "'") { const e = text.indexOf(c, i + 1); if (e < 0) break; i = e + 1; continue; }
        if (text.startsWith('<!--', i)) { const e = text.indexOf('-->', i + 4); if (e < 0) break; i = e + 3; continue; }
        i++;
      }
      fail('internal subset not finished', from);
      return n;
    };

    const parseStartTag = () => {
      const tagAt = pos;
      pos++;
      const qname = readName();
      const raw = [];
      for (;;) {
        const ws = pos < n && XML_WS.test(text[pos]);
        skipWs();
        if (pos >= n) fail("Couldn't find end of Start Tag " + qname, tagAt);
        if (text[pos] === '>' || text.startsWith('/>', pos)) break;
        if (!ws) fail('attributes construct error');
        const an = readName();
        skipWs();
        if (text[pos] !== '=') fail('Specification mandates value for attribute ' + an);
        pos++;
        skipWs();
        const q = text[pos];
        if (q !== '"' && q !== "'") fail('AttValue: " or \' expected');
        const end = text.indexOf(q, pos + 1);
        if (end < 0) fail('AttValue: ' + q + ' expected');
        const rv = text.slice(pos + 1, end);
        const lt = rv.indexOf('<');
        if (lt >= 0) fail("Unescaped '<' not allowed in attributes values", pos + 1 + lt);
        const v = expandRefs(rv, pos + 1, 0).replace(/[\t\n\r]/g, ' ');
        if (raw.some(r => r.name === an)) fail('Attribute ' + an + ' redefined');
        raw.push({ name: an, value: v, at: pos });
        pos = end + 1;
      }
      const selfClose = text[pos] === '/';
      pos += selfClose ? 2 : 1;
      if (rootClosed) fail('Extra content at the end of the document', tagAt);
      // Namespace declarations first, then names.
      const scope = {};
      for (const a of raw) {
        if (a.name === 'xmlns') scope[''] = a.value;
        else if (a.name.startsWith('xmlns:')) {
          if (!a.value) fail('xmlns:' + a.name.slice(6) + ': Empty XML namespace is not allowed', a.at);
          scope[a.name.slice(6)] = a.value;
        }
      }
      nsStack.push(scope);
      const c = qname.indexOf(':');
      const ns = resolve(c > 0 ? qname.slice(0, c) : null, tagAt, false);
      const el = new DomElement(qname, ns, doc);
      for (const a of raw) {
        let ans = null;
        if (a.name === 'xmlns' || a.name.startsWith('xmlns:')) ans = NS_XMLNS;
        else {
          const ac = a.name.indexOf(':');
          if (ac > 0) ans = resolve(a.name.slice(0, ac), a.at, true);
        }
        el.attributes.push(new DomAttr(a.name, a.value, ans, el));
      }
      insert(cur(), el, null);
      rootSeen = true;
      if (selfClose) {
        nsStack.pop();
        if (!stack.length) rootClosed = true;
      } else {
        stack.push(el);
      }
    };

    const parseEndTag = () => {
      const at = pos;
      pos += 2;
      const qname = readName();
      skipWs();
      if (text[pos] !== '>') fail('expected \'>\'');
      pos++;
      const open = stack[stack.length - 1];
      if (!open) fail('Extra content at the end of the document', at);
      if (open._qname !== qname) fail('Opening and ending tag mismatch: ' + open._qname + ' and ' + qname, at);
      stack.pop();
      nsStack.pop();
      if (!stack.length) rootClosed = true;
    };

    try {
      // An XML declaration, only at the very start.
      if (text.startsWith('<?xml', 0) && /[\s?]/.test(text[5] || '')) {
        const end = text.indexOf('?>');
        if (end < 0) fail('parsing XML declaration: \'?>\' expected');
        pos = end + 2;
      }
      while (pos < n) {
        const lt = text.indexOf('<', pos);
        if (lt < 0) { addText(expandRefs(text.slice(pos), pos, 0)); pos = n; break; }
        if (lt > pos) { addText(expandRefs(text.slice(pos, lt), pos, 0)); pos = lt; }
        if (text.startsWith('<!--', pos)) {
          const end = text.indexOf('-->', pos + 4);
          if (end < 0) fail('Comment not terminated');
          insert(cur(), new DomComment(text.slice(pos + 4, end), doc), null);
          pos = end + 3;
        } else if (text.startsWith('<![CDATA[', pos)) {
          if (!stack.length) fail('Extra content at the end of the document');
          const end = text.indexOf(']]>', pos + 9);
          if (end < 0) fail('CData section not finished');
          insert(cur(), new DomCdata(text.slice(pos + 9, end), doc), null);
          pos = end + 3;
        } else if (text.startsWith('<!DOCTYPE', pos)) {
          if (rootSeen) fail('Extra content at the end of the document');
          parseDoctype();
        } else if (text.startsWith('<?', pos)) {
          const end = text.indexOf('?>', pos + 2);
          if (end < 0) fail('PI not terminated');
          const body = text.slice(pos + 2, end);
          const m = /^([^\s]+)\s*([\s\S]*)$/.exec(body);
          if (!m) fail('xmlParsePI : no target name');
          if (m[1].toLowerCase() === 'xml') fail('XML declaration allowed only at the start of the document');
          insert(cur(), new DomPI(m[1], m[2], doc), null);
          pos = end + 2;
        } else if (text.startsWith('</', pos)) {
          parseEndTag();
        } else {
          parseStartTag();
        }
      }
      if (stack.length) fail('Premature end of data in tag ' + stack[stack.length - 1]._qname, n);
      if (!rootSeen) fail('Document is empty', n);
    } catch (e) {
      if (!(e instanceof XmlError)) throw e;
      markError(doc, e.message);
    }
    return doc;
  }

  // What a browser puts in a document that is not well formed.
  function markError(doc, message) {
    const pe = new DomElement('parsererror', NS_HTML, doc);
    pe.attributes.push(new DomAttr('style', 'display: block; white-space: pre; border: 2px solid #c77; padding: 0 1em 0 1em; margin: 1em; background-color: #fdd; color: black', null, pe));
    const h3 = new DomElement('h3', NS_HTML, doc);
    insert(h3, new DomText('This page contains the following errors:', doc), null);
    const div = new DomElement('div', NS_HTML, doc);
    div.attributes.push(new DomAttr('style', 'font-family:monospace;font-size:12px', null, div));
    insert(div, new DomText(message + '\n', doc), null);
    const h3b = new DomElement('h3', NS_HTML, doc);
    insert(h3b, new DomText('Below is a rendering of the page up to the first error.', doc), null);
    insert(pe, h3, null);
    insert(pe, div, null);
    insert(pe, h3b, null);
    const root = doc.documentElement;
    if (root) {
      insert(root, pe, root.firstChild);
    } else {
      const html = new DomElement('html', NS_HTML, doc);
      const body = new DomElement('body', NS_HTML, doc);
      insert(html, body, null);
      insert(body, pe, null);
      insert(doc, html, null);
    }
  }

  // ── HTML ────────────────────────────────────────────────────────────────

  const RAWTEXT = new Set(['script', 'style', 'xmp', 'iframe', 'noembed', 'noframes']);
  const RCDATA = new Set(['title', 'textarea']);
  const HEAD_TAGS = new Set(['base', 'basefont', 'bgsound', 'link', 'meta', 'title', 'noscript', 'noframes', 'style', 'script', 'template']);
  const CLOSES_P = new Set(['address', 'article', 'aside', 'blockquote', 'center', 'details', 'dialog', 'dir', 'div',
    'dl', 'fieldset', 'figcaption', 'figure', 'footer', 'header', 'hgroup', 'main', 'menu', 'nav', 'ol', 'p', 'search',
    'section', 'summary', 'ul', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'pre', 'listing', 'form', 'plaintext', 'hr', 'xmp', 'table']);
  const HEADINGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
  const SPECIAL = new Set(['address', 'applet', 'area', 'article', 'aside', 'base', 'basefont', 'bgsound', 'blockquote',
    'body', 'br', 'button', 'caption', 'center', 'col', 'colgroup', 'dd', 'details', 'dir', 'div', 'dl', 'dt', 'embed',
    'fieldset', 'figcaption', 'figure', 'footer', 'form', 'frame', 'frameset', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'head', 'header', 'hgroup', 'hr', 'html', 'iframe', 'img', 'input', 'keygen', 'li', 'link', 'listing', 'main',
    'marquee', 'menu', 'meta', 'nav', 'noembed', 'noframes', 'noscript', 'object', 'ol', 'p', 'param', 'plaintext',
    'pre', 'script', 'search', 'section', 'select', 'source', 'style', 'summary', 'table', 'tbody', 'td', 'template',
    'textarea', 'tfoot', 'th', 'thead', 'title', 'tr', 'track', 'ul', 'wbr', 'xmp']);
  const SCOPE_STOP = new Set(['applet', 'caption', 'html', 'table', 'td', 'th', 'marquee', 'object', 'template']);
  const SVG_CASE = {};
  for (const t of ['altGlyph', 'altGlyphDef', 'altGlyphItem', 'animateColor', 'animateMotion', 'animateTransform',
    'clipPath', 'feBlend', 'feColorMatrix', 'feComponentTransfer', 'feComposite', 'feConvolveMatrix',
    'feDiffuseLighting', 'feDisplacementMap', 'feDistantLight', 'feDropShadow', 'feFlood', 'feFuncA', 'feFuncB',
    'feFuncG', 'feFuncR', 'feGaussianBlur', 'feImage', 'feMerge', 'feMergeNode', 'feMorphology', 'feOffset',
    'fePointLight', 'feSpecularLighting', 'feSpotLight', 'feTile', 'feTurbulence', 'foreignObject', 'glyphRef',
    'linearGradient', 'radialGradient', 'textPath']) SVG_CASE[t.toLowerCase()] = t;
  const TABLE_SECTIONS = new Set(['tbody', 'thead', 'tfoot']);

  // Tokens: { t: 'text'|'start'|'end'|'comment'|'doctype', ... }
  function* tokenizeHtml(text, state) {
    const n = text.length;
    let pos = 0;
    let rawEnd = null; // tag name whose end tag ends raw text
    let rawRc = false;
    while (pos < n) {
      if (rawEnd) {
        // Raw text / RCDATA up to `</name` followed by space, / or >.
        let i = pos;
        let end = -1;
        for (;;) {
          const k = text.indexOf('</', i);
          if (k < 0) break;
          const cand = text.slice(k + 2, k + 2 + rawEnd.length).toLowerCase();
          const after = text[k + 2 + rawEnd.length];
          if (cand === rawEnd && (after === undefined || /[\t\n\f />]/.test(after))) { end = k; break; }
          i = k + 2;
        }
        const body = text.slice(pos, end < 0 ? n : end);
        if (body) yield { t: 'text', s: rawRc ? decodeHtmlRefs(body, false) : body };
        pos = end < 0 ? n : end;
        rawEnd = null;
        if (end < 0) break;
      }
      const lt = text.indexOf('<', pos);
      if (lt < 0) { yield { t: 'text', s: decodeHtmlRefs(text.slice(pos), false) }; break; }
      if (lt > pos) yield { t: 'text', s: decodeHtmlRefs(text.slice(pos, lt), false) };
      pos = lt;
      const c = text[pos + 1];
      if (text.startsWith('<!--', pos)) {
        let end = text.indexOf('-->', pos + 4);
        let body;
        if (text.startsWith('<!-->', pos)) { body = ''; end = pos + 2; }
        else if (text.startsWith('<!--->', pos)) { body = ''; end = pos + 3; }
        else body = text.slice(pos + 4, end < 0 ? n : end);
        yield { t: 'comment', s: body };
        pos = end < 0 ? n : end + 3;
        continue;
      }
      if (c === '!') {
        const end = text.indexOf('>', pos + 2);
        const body = text.slice(pos + 2, end < 0 ? n : end);
        if (/^doctype/i.test(body)) {
          const m = /^doctype\s*([^\s>]*)/i.exec(body);
          yield { t: 'doctype', name: (m && m[1] ? m[1] : '').toLowerCase() };
        } else {
          yield { t: 'comment', s: body.startsWith('[CDATA[') ? body : body };
        }
        pos = end < 0 ? n : end + 1;
        continue;
      }
      if (c === '?') {
        const end = text.indexOf('>', pos + 2);
        yield { t: 'comment', s: text.slice(pos + 1, end < 0 ? n : end) };
        pos = end < 0 ? n : end + 1;
        continue;
      }
      if (c === '/') {
        const d = text[pos + 2];
        if (d && /[A-Za-z]/.test(d)) {
          let i = pos + 2;
          while (i < n && !/[\t\n\f />]/.test(text[i])) i++;
          const name = text.slice(pos + 2, i).toLowerCase();
          const end = skipTagRest(text, i);
          yield { t: 'end', name };
          pos = end;
          continue;
        }
        if (d === '>') { pos += 3; continue; }
        if (d === undefined) { yield { t: 'text', s: '</' }; pos = n; continue; }
        const end = text.indexOf('>', pos + 2);
        yield { t: 'comment', s: text.slice(pos + 2, end < 0 ? n : end) };
        pos = end < 0 ? n : end + 1;
        continue;
      }
      if (c && /[A-Za-z]/.test(c)) {
        let i = pos + 1;
        while (i < n && !/[\t\n\f />]/.test(text[i])) i++;
        const name = text.slice(pos + 1, i).toLowerCase();
        const attrs = [];
        let selfClose = false;
        // Attributes.
        for (;;) {
          while (i < n && /[\t\n\f\r /]/.test(text[i])) {
            if (text[i] === '/' && text[i + 1] === '>') { selfClose = true; i++; break; }
            i++;
          }
          if (selfClose || i >= n || text[i] === '>') break;
          let j = i;
          // A name may start with `=`; it then runs to the next space, /, > or =.
          j++;
          while (j < n && !/[\t\n\f\r />=]/.test(text[j])) j++;
          const an = text.slice(i, j).toLowerCase();
          i = j;
          while (i < n && /[\t\n\f\r ]/.test(text[i])) i++;
          let value = '';
          if (text[i] === '=') {
            i++;
            while (i < n && /[\t\n\f\r ]/.test(text[i])) i++;
            const q = text[i];
            if (q === '"' || q === "'") {
              const e = text.indexOf(q, i + 1);
              value = text.slice(i + 1, e < 0 ? n : e);
              i = e < 0 ? n : e + 1;
            } else {
              const s0 = i;
              while (i < n && !/[\t\n\f\r >]/.test(text[i])) i++;
              value = text.slice(s0, i);
            }
            value = decodeHtmlRefs(value, true);
          }
          if (!attrs.some(a => a.name === an)) attrs.push({ name: an, value });
        }
        if (i >= n) { pos = n; break; }
        pos = i + 1;
        yield { t: 'start', name, attrs, selfClose };
        if (RAWTEXT.has(name) || RCDATA.has(name)) {
          // The tree builder says whether the element it just opened is
          // HTML (`state.raw`); foreign content keeps tokenizing normally.
          if (state.raw) { rawEnd = name; rawRc = RCDATA.has(name); }
        } else if (name === 'plaintext' && state.raw) {
          yield { t: 'text', s: text.slice(pos) };
          pos = n;
        }
        continue;
      }
      // A lone `<`.
      yield { t: 'text', s: '<' };
      pos++;
    }
  }

  function skipTagRest(text, from) {
    let i = from;
    const n = text.length;
    while (i < n) {
      const ch = text[i];
      if (ch === '>') return i + 1;
      if (ch === '"' || ch === "'") {
        // Only inside an attribute value (after `=`).
        let k = i - 1;
        while (k > from && /[\t\n\f\r ]/.test(text[k])) k--;
        if (text[k] === '=') { const e = text.indexOf(ch, i + 1); if (e < 0) return n; i = e + 1; continue; }
      }
      i++;
    }
    return n;
  }

  function parseHtml(input) {
    const text = String(input).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
    const doc = new DomDocument(true, 'text/html');
    const b = htmlBuilder(doc, null);
    b.run(text);
    return doc;
  }

  function parseHtmlFragment(input, doc) {
    const d = doc && doc._html ? doc : new DomDocument(true, 'text/html');
    const text = String(input).replace(/\r\n?/g, '\n');
    const holder = new DomElement('body', NS_HTML, d);
    const b = htmlBuilder(d, holder);
    b.run(text);
    const out = holder.childNodes.slice();
    detachAll(holder);
    return out;
  }

  function htmlBuilder(doc, fragmentRoot) {
    let html = null, head = null, body = null;
    let mode = fragmentRoot ? 'body' : 'initial';
    const stack = fragmentRoot ? [fragmentRoot] : [];
    let formOpen = null;
    const current = () => stack[stack.length - 1];

    const el = (name, attrs, ns) => {
      let qn = name;
      if (ns === NS_SVG && SVG_CASE[name]) qn = SVG_CASE[name];
      const e = new DomElement(qn, ns || NS_HTML, doc);
      for (const a of (attrs || [])) {
        let an = a.name;
        let ans = null;
        if (ns && ns !== NS_HTML) {
          if (an === 'xlink:href' || an.startsWith('xlink:')) ans = 'http://www.w3.org/1999/xlink';
          else if (an === 'xmlns' || an.startsWith('xmlns:')) ans = NS_XMLNS;
          else if (an.startsWith('xml:')) ans = NS_XML;
          if (ns === NS_SVG && an === 'definitionurl') an = 'definitionURL';
        }
        e.attributes.push(new DomAttr(an, a.value, ans, e));
      }
      return e;
    };
    const addText = (parent, s) => {
      if (!s) return;
      const last = parent.lastChild;
      if (last && last.nodeType === TEXT) last.data += s;
      else insert(parent, new DomText(s, doc), null);
    };
    const ensureHtml = () => {
      if (!html) { html = el('html'); insert(doc, html, null); stack.push(html); }
    };
    const ensureHead = () => {
      ensureHtml();
      if (!head) { head = el('head'); insert(html, head, null); }
    };
    const ensureBody = () => {
      ensureHead();
      if (!body) {
        body = el('body');
        insert(html, body, null);
        while (stack.length > 1) stack.pop();
        stack.push(body);
      }
      mode = 'body';
    };
    const inScope = (name, extra) => {
      for (let i = stack.length - 1; i >= 0; i--) {
        const e = stack[i];
        if (e.namespaceURI === NS_HTML && e.localName === name) return true;
        if (e.namespaceURI === NS_HTML && (SCOPE_STOP.has(e.localName) || (extra && extra.has(e.localName)))) return false;
        if (e === fragmentRoot) return false;
      }
      return false;
    };
    const popUntil = (pred) => {
      while (stack.length > (fragmentRoot ? 1 : 1)) {
        const e = stack.pop();
        if (pred(e)) return;
      }
    };
    const closeP = () => {
      if (inScope('p', new Set(['button']))) popUntil(e => e.namespaceURI === NS_HTML && e.localName === 'p');
    };
    const isHtmlName = (e, names) => e.namespaceURI === NS_HTML && names.has(e.localName);
    const inForeign = () => {
      const c = current();
      return c && c.namespaceURI && c.namespaceURI !== NS_HTML;
    };

    const startInBody = (tok) => {
      const name = tok.name;
      const parent = current();
      // Foreign content: everything nests, no HTML rules, until it closes.
      if (inForeign()) {
        const BREAKOUT = new Set(['b', 'big', 'blockquote', 'body', 'br', 'center', 'code', 'dd', 'div', 'dl', 'dt',
          'em', 'embed', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'head', 'hr', 'i', 'img', 'li', 'listing', 'menu', 'meta',
          'nobr', 'ol', 'p', 'pre', 'ruby', 's', 'small', 'span', 'strong', 'strike', 'sub', 'sup', 'table', 'tt', 'u',
          'ul', 'var']);
        const fo = parent.namespaceURI === NS_SVG && ['foreignObject', 'desc', 'title'].includes(parent.localName);
        if (!fo && (BREAKOUT.has(name) || (name === 'font' && tok.attrs.some(a => ['color', 'face', 'size'].includes(a.name))))) {
          while (stack.length > 1 && current().namespaceURI !== NS_HTML) stack.pop();
          return startInBody(tok);
        }
        if (!fo) {
          const e = el(name, tok.attrs, parent.namespaceURI);
          insert(parent, e, null);
          if (!tok.selfClose) stack.push(e);
          return;
        }
      }
      if (name === 'html') {
        for (const a of tok.attrs) if (!html.hasAttribute(a.name)) html.attributes.push(new DomAttr(a.name, a.value, null, html));
        return;
      }
      if (name === 'body') {
        if (body) for (const a of tok.attrs) if (!body.hasAttribute(a.name)) body.attributes.push(new DomAttr(a.name, a.value, null, body));
        return;
      }
      if (name === 'head' || name === 'frameset') return;
      if (name === 'svg' || name === 'math') {
        const e = el(name, tok.attrs, name === 'svg' ? NS_SVG : NS_MATH);
        insert(parent, e, null);
        if (!tok.selfClose) stack.push(e);
        return;
      }
      if (CLOSES_P.has(name)) {
        if (!(name === 'table' && !doc.doctype)) closeP();
        if (HEADINGS.has(name) && isHtmlName(current(), HEADINGS)) stack.pop();
        if (name === 'form') {
          if (formOpen) return;
        }
      }
      if (name === 'li' || name === 'dd' || name === 'dt') {
        const names = name === 'li' ? new Set(['li']) : new Set(['dd', 'dt']);
        for (let i = stack.length - 1; i > 0; i--) {
          const e = stack[i];
          if (isHtmlName(e, names)) { while (stack.length > i) stack.pop(); break; }
          if (e.namespaceURI === NS_HTML && SPECIAL.has(e.localName) && !['address', 'div', 'p'].includes(e.localName)) break;
        }
        closeP();
      }
      if (name === 'a') {
        for (let i = stack.length - 1; i > 0; i--) {
          if (isHtmlName(stack[i], new Set(['a']))) { while (stack.length > i) stack.pop(); break; }
        }
      }
      if (name === 'option' && isHtmlName(current(), new Set(['option']))) stack.pop();
      if (name === 'optgroup') {
        if (isHtmlName(current(), new Set(['option']))) stack.pop();
        if (isHtmlName(current(), new Set(['optgroup']))) stack.pop();
      }
      if (name === 'td' || name === 'th') {
        for (let i = stack.length - 1; i > 0; i--) {
          const e = stack[i];
          if (isHtmlName(e, new Set(['td', 'th']))) { while (stack.length > i) stack.pop(); break; }
          if (isHtmlName(e, new Set(['tr', 'table', 'tbody', 'thead', 'tfoot']))) break;
        }
      }
      if (name === 'tr') {
        for (let i = stack.length - 1; i > 0; i--) {
          const e = stack[i];
          if (isHtmlName(e, new Set(['tr', 'td', 'th']))) { while (stack.length > i) stack.pop(); }
          if (isHtmlName(e, new Set(['table', 'tbody', 'thead', 'tfoot']))) break;
        }
      }
      if (TABLE_SECTIONS.has(name) || name === 'caption' || name === 'colgroup') {
        for (let i = stack.length - 1; i > 0; i--) {
          const e = stack[i];
          if (isHtmlName(e, new Set(['table']))) { while (stack.length > i + 1) stack.pop(); break; }
        }
      }
      const tag = name === 'image' ? 'img' : name;
      const e = el(tag, tok.attrs, NS_HTML);
      insert(current(), e, null);
      if (tag === 'form') formOpen = e;
      if (VOID.has(tag)) return;
      stack.push(e);
    };

    const endInBody = (tok) => {
      const name = tok.name;
      if (inForeign()) {
        for (let i = stack.length - 1; i > 0; i--) {
          const e = stack[i];
          if (e.namespaceURI === NS_HTML) break;
          if (e.localName.toLowerCase() === name) { while (stack.length > i) stack.pop(); return; }
        }
      }
      if (name === 'body' || name === 'html') return;
      if (name === 'br') { startInBody({ name: 'br', attrs: [], selfClose: false }); return; }
      if (name === 'p') {
        if (!inScope('p', new Set(['button']))) { insert(current(), el('p'), null); return; }
        popUntil(e => isHtmlName(e, new Set(['p'])));
        return;
      }
      if (name === 'form') {
        const f = formOpen;
        formOpen = null;
        if (f && stack.includes(f)) { const i = stack.indexOf(f); stack.splice(i, 1); }
        return;
      }
      if (HEADINGS.has(name)) {
        let found = false;
        for (let i = stack.length - 1; i > 0; i--) if (isHtmlName(stack[i], HEADINGS)) { found = true; break; }
        if (found) popUntil(e => isHtmlName(e, HEADINGS));
        return;
      }
      // Any other end tag: close the nearest open element of that name,
      // unless a special element stands in between.
      for (let i = stack.length - 1; i > 0; i--) {
        const e = stack[i];
        if (e === fragmentRoot) return;
        if (e.namespaceURI === NS_HTML && e.localName === name) { while (stack.length > i) stack.pop(); return; }
        if (e.namespaceURI === NS_HTML && SPECIAL.has(e.localName)) return;
      }
    };

    const run = (text) => {
      const state = { raw: true };
      const it = tokenizeHtml(text, state);
      let pending = null;
      for (;;) {
        // Tell the tokenizer whether a raw-text start tag is HTML (foreign
        // content tokenizes its <script> / <style> normally).
        state.raw = !inForeign();
        const r = pending ? { value: pending, done: false } : it.next();
        pending = null;
        if (r.done) break;
        const tok = r.value;
        if (mode === 'initial') {
          if (tok.t === 'doctype') { insert(doc, new DomDoctype(tok.name, '', '', doc), null); mode = 'beforeHtml'; continue; }
          mode = 'beforeHtml';
        }
        if (mode === 'beforeHtml') {
          if (tok.t === 'doctype') continue;
          if (tok.t === 'comment') { insert(doc, new DomComment(tok.s, doc), null); continue; }
          if (tok.t === 'text') {
            const s = tok.s.replace(/^[\t\n\f\r ]+/, '');
            if (!s) continue;
            tok.s = s;
          }
          if (tok.t === 'start' && tok.name === 'html') {
            html = el('html', tok.attrs);
            insert(doc, html, null);
            stack.push(html);
            mode = 'beforeHead';
            continue;
          }
          ensureHtml();
          mode = 'beforeHead';
        }
        if (mode === 'beforeHead') {
          if (tok.t === 'text') {
            const s = tok.s.replace(/^[\t\n\f\r ]+/, '');
            if (!s) continue;
            tok.s = s;
          }
          if (tok.t === 'comment') { insert(current(), new DomComment(tok.s, doc), null); continue; }
          if (tok.t === 'doctype') continue;
          if (tok.t === 'start' && tok.name === 'html') { startInBody(tok); continue; }
          if (tok.t === 'start' && tok.name === 'head') {
            head = el('head', tok.attrs); insert(html, head, null); stack.push(head); mode = 'head'; continue;
          }
          if (tok.t === 'end' && !['head', 'body', 'html', 'br'].includes(tok.name)) continue;
          ensureHead();
          stack.push(head);
          mode = 'head';
        }
        if (mode === 'head') {
          if (tok.t === 'text') {
            const m = /^[\t\n\f\r ]+/.exec(tok.s);
            if (m) addText(current(), m[0]);
            const rest = tok.s.slice(m ? m[0].length : 0);
            if (!rest) continue;
            tok.s = rest;
          } else if (tok.t === 'comment') { insert(current(), new DomComment(tok.s, doc), null); continue; }
          else if (tok.t === 'doctype') continue;
          else if (tok.t === 'start' && tok.name === 'html') { startInBody(tok); continue; }
          else if (tok.t === 'start' && HEAD_TAGS.has(tok.name)) {
            const e = el(tok.name, tok.attrs);
            insert(current(), e, null);
            if (!VOID.has(tok.name)) {
              if (tok.name === 'noscript' || tok.name === 'template') stack.push(e);
              else {
                // Raw text / RCDATA: the next token is its text, then its end.
                stack.push(e);
                mode = 'headText';
              }
            }
            continue;
          } else if (tok.t === 'start' && tok.name === 'head') continue;
          else if (tok.t === 'end' && (tok.name === 'noscript' || tok.name === 'template') && isHtmlName(current(), new Set([tok.name]))) {
            stack.pop(); continue;
          } else if (tok.t === 'end' && tok.name === 'head') {
            while (stack.length && current() !== head) stack.pop();
            stack.pop(); mode = 'afterHead'; continue;
          } else if (tok.t === 'end' && !['body', 'html', 'br'].includes(tok.name)) continue;
          // Anything else ends the head.
          while (stack.length && current() !== head) stack.pop();
          if (current() === head) stack.pop();
          mode = 'afterHead';
        }
        if (mode === 'headText') {
          if (tok.t === 'text') { addText(current(), tok.s); continue; }
          stack.pop();
          mode = 'head';
          if (tok.t === 'end') continue;
          pending = tok;
          continue;
        }
        if (mode === 'afterHead') {
          if (tok.t === 'text') {
            const m = /^[\t\n\f\r ]+/.exec(tok.s);
            if (m) addText(html, m[0]);
            const rest = tok.s.slice(m ? m[0].length : 0);
            if (!rest) continue;
            tok.s = rest;
          } else if (tok.t === 'comment') { insert(html, new DomComment(tok.s, doc), null); continue; }
          else if (tok.t === 'doctype') continue;
          else if (tok.t === 'start' && tok.name === 'html') { startInBody(tok); continue; }
          else if (tok.t === 'start' && tok.name === 'body') {
            body = el('body', tok.attrs); insert(html, body, null); stack.push(body); mode = 'body'; continue;
          } else if (tok.t === 'start' && tok.name === 'frameset') {
            const fs = el('frameset', tok.attrs); insert(html, fs, null); stack.push(fs); mode = 'frameset'; continue;
          } else if (tok.t === 'start' && HEAD_TAGS.has(tok.name)) {
            // A head element after </head> still goes into the head.
            stack.push(head);
            const e = el(tok.name, tok.attrs);
            insert(head, e, null);
            if (!VOID.has(tok.name)) { stack.push(e); mode = 'afterHeadText'; } else stack.pop();
            continue;
          } else if (tok.t === 'end' && !['body', 'html', 'br'].includes(tok.name)) continue;
          ensureBody();
        }
        if (mode === 'afterHeadText') {
          if (tok.t === 'text') { addText(current(), tok.s); continue; }
          stack.pop(); stack.pop();
          mode = 'afterHead';
          if (tok.t === 'end') continue;
          pending = tok;
          continue;
        }
        if (mode === 'frameset') {
          if (tok.t === 'start' && (tok.name === 'frame' || tok.name === 'frameset')) {
            const e = el(tok.name, tok.attrs); insert(current(), e, null);
            if (tok.name === 'frameset') stack.push(e);
          } else if (tok.t === 'end' && tok.name === 'frameset' && stack.length > 1) stack.pop();
          else if (tok.t === 'text') { const w = tok.s.replace(/[^\t\n\f\r ]/g, ''); if (w) addText(current(), w); }
          continue;
        }
        // In body.
        if (tok.t === 'text') {
          const c = current();
          // A leading newline right after <pre>, <listing> or <textarea> is dropped.
          if (c.namespaceURI === NS_HTML && ['pre', 'listing', 'textarea'].includes(c.localName) && !c.childNodes.length && tok.s[0] === '\n') tok.s = tok.s.slice(1);
          addText(c, tok.s);
        } else if (tok.t === 'comment') insert(current(), new DomComment(tok.s, doc), null);
        else if (tok.t === 'start') startInBody(tok);
        else if (tok.t === 'end') endInBody(tok);
      }
      if (!fragmentRoot) {
        ensureHtml();
        if (!head) ensureHead();
        if (!body && mode !== 'frameset' && !html.childNodes.some(c => c.nodeType === ELEMENT && c.localName === 'frameset')) {
          body = el('body');
          insert(html, body, null);
        }
      }
    };

    return { run };
  }

  // ── Selectors ───────────────────────────────────────────────────────────

  const _selCache = new Map();

  function parseSelector(src) {
    const s = String(src);
    if (_selCache.has(s)) return _selCache.get(s);
    let i = 0;
    const n = s.length;
    const bad = () => { throw new Error("SyntaxError: '" + s + "' is not a valid selector"); };
    const ws = () => { while (i < n && /[\t\n\f\r ]/.test(s[i])) i++; };
    const ident = () => {
      let out = '';
      while (i < n) {
        const c = s[i];
        if (c === '\\') {
          const h = /^[0-9A-Fa-f]{1,6} ?/.exec(s.slice(i + 1));
          if (h) { out += String.fromCodePoint(parseInt(h[0], 16)); i += 1 + h[0].length; }
          else { out += s[i + 1] || ''; i += 2; }
          continue;
        }
        if (/[A-Za-z0-9_\-\u0080-\uFFFF]/.test(c)) { out += c; i++; continue; }
        break;
      }
      return out;
    };
    const compound = () => {
      const c = { tag: null, id: null, classes: [], attrs: [], scope: false, not: [], first: false, last: false };
      let any = false;
      if (s[i] === '*') { i++; any = true; }
      else if (i < n && /[A-Za-z_\\\u0080-\uFFFF-]/.test(s[i])) { c.tag = ident(); any = true; }
      for (;;) {
        const ch = s[i];
        if (ch === '#') { i++; c.id = ident(); any = true; continue; }
        if (ch === '.') { i++; c.classes.push(ident()); any = true; continue; }
        if (ch === '[') {
          i++; ws();
          const name = ident();
          if (!name) bad();
          ws();
          let op = null, value = null, ci = false;
          if (s[i] === ']') { i++; c.attrs.push({ name, op, value, ci }); any = true; continue; }
          const m = /^([~|^$*]?=)/.exec(s.slice(i));
          if (!m) bad();
          op = m[1]; i += op.length; ws();
          if (s[i] === '"' || s[i] === "'") {
            const q = s[i];
            let j = i + 1, v = '';
            while (j < n && s[j] !== q) { if (s[j] === '\\') { v += s[j + 1] || ''; j += 2; } else v += s[j++]; }
            if (j >= n) bad();
            value = v; i = j + 1;
          } else value = ident();
          ws();
          if (s[i] === 'i' || s[i] === 'I') { ci = true; i++; ws(); } else if (s[i] === 's' || s[i] === 'S') { i++; ws(); }
          if (s[i] !== ']') bad();
          i++;
          c.attrs.push({ name, op, value, ci });
          any = true;
          continue;
        }
        if (ch === ':') {
          i++;
          if (s[i] === ':') bad();
          const p = ident().toLowerCase();
          if (p === 'scope') c.scope = true;
          else if (p === 'first-child') c.first = true;
          else if (p === 'last-child') c.last = true;
          else if (p === 'not' && s[i] === '(') {
            i++;
            const depth = i;
            let k = i, lvl = 1;
            while (k < n && lvl) { if (s[k] === '(') lvl++; else if (s[k] === ')') lvl--; if (lvl) k++; }
            if (lvl) bad();
            c.not.push(parseSelector(s.slice(depth, k)));
            i = k + 1;
          } else bad();
          any = true;
          continue;
        }
        break;
      }
      if (!any) bad();
      return c;
    };
    const groups = [];
    ws();
    for (;;) {
      const seq = [];
      let comb = null;
      for (;;) {
        seq.push({ comb, c: compound() });
        const before = i;
        ws();
        if (i >= n || s[i] === ',') break;
        if (s[i] === '>') { comb = '>'; i++; ws(); continue; }
        if (s[i] === '+' || s[i] === '~') { comb = s[i]; i++; ws(); continue; }
        if (i > before) { comb = ' '; continue; }
        bad();
      }
      groups.push(seq);
      if (i >= n) break;
      i++; // ','
      ws();
    }
    if (_selCache.size > 256) _selCache.clear();
    _selCache.set(s, groups);
    return groups;
  }

  function matchCompound(c, e, scope) {
    if (e.nodeType !== ELEMENT) return false;
    const htmlDoc = isHtmlEl(e);
    if (c.tag !== null) {
      if (htmlDoc ? e.localName !== c.tag.toLowerCase() : e.localName !== c.tag) return false;
    }
    if (c.scope && e !== scope) return false;
    if (c.id !== null && e.getAttribute('id') !== c.id) return false;
    if (c.classes.length) {
      const cls = (e.getAttribute('class') || '').split(/[\t\n\f\r ]+/);
      for (const k of c.classes) if (!cls.includes(k)) return false;
    }
    for (const a of c.attrs) {
      let attr = null;
      const want = htmlDoc ? a.name.toLowerCase() : a.name;
      for (const x of e.attributes) if ((htmlDoc ? x.name.toLowerCase() : x.name) === want) { attr = x; break; }
      if (!attr) return false;
      if (a.op === null) continue;
      let v = attr.value, w = a.value;
      if (a.ci) { v = v.toLowerCase(); w = w.toLowerCase(); }
      if (a.op === '=' && v !== w) return false;
      if (a.op === '~=' && !v.split(/[\t\n\f\r ]+/).includes(w)) return false;
      if (a.op === '|=' && !(v === w || v.startsWith(w + '-'))) return false;
      if (a.op === '^=' && !(w && v.startsWith(w))) return false;
      if (a.op === '$=' && !(w && v.endsWith(w))) return false;
      if (a.op === '*=' && !(w && v.includes(w))) return false;
    }
    if (c.first && e.previousElementSibling) return false;
    if (c.last && e.nextElementSibling) return false;
    for (const g of c.not) if (matchesList(g, e, scope)) return false;
    return true;
  }

  function matchSeq(seq, k, e, scope) {
    if (!matchCompound(seq[k].c, e, scope)) return false;
    if (k === 0) return true;
    const comb = seq[k].comb;
    if (comb === '>') {
      const p = e.parentNode;
      return !!p && p.nodeType === ELEMENT && matchSeq(seq, k - 1, p, scope);
    }
    if (comb === '+') {
      const p = e.previousElementSibling;
      return !!p && matchSeq(seq, k - 1, p, scope);
    }
    if (comb === '~') {
      for (let p = e.previousElementSibling; p; p = p.previousElementSibling) if (matchSeq(seq, k - 1, p, scope)) return true;
      return false;
    }
    for (let p = e.parentNode; p && p.nodeType === ELEMENT; p = p.parentNode) if (matchSeq(seq, k - 1, p, scope)) return true;
    return false;
  }

  function matchesList(groups, e, scope) {
    for (const seq of groups) if (matchSeq(seq, seq.length - 1, e, scope)) return true;
    return false;
  }

  function selectAll(root, sel, first) {
    const groups = parseSelector(sel);
    const scope = root.nodeType === ELEMENT ? root : null;
    const out = [];
    for (const e of descendants(root)) {
      if (e.nodeType !== ELEMENT) continue;
      if (matchesList(groups, e, scope)) { out.push(e); if (first) break; }
    }
    return out;
  }

  // ── DOMParser ───────────────────────────────────────────────────────────

  const XML_TYPES = new Set(['text/xml', 'application/xml', 'application/xhtml+xml', 'image/svg+xml']);

  class DOMParser {
    parseFromString(string, type) {
      const t = String(type || '');
      if (t === 'text/html') return parseHtml(string);
      if (XML_TYPES.has(t)) return parseXml(string, t);
      throw new TypeError("Failed to execute 'parseFromString' on 'DOMParser': The provided value '" + t + "' is not a valid enum value of type DOMParserSupportedType.");
    }
  }

  // The page's `document`: an empty HTML document to build detached
  // elements in.
  function createDocument() {
    return parseHtml('');
  }

  return Object.freeze({
    DOMParser, createDocument, parseHtml, parseXml, serialize,
    Node: DomNode, Element: DomElement, Text: DomText, Document: DomDocument,
    DocumentFragment: DomFragment, Comment: DomComment, Attr: DomAttr,
    NS_HTML, NS_SVG,
  });
})();
