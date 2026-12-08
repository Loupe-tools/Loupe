'use strict';
// ════════════════════════════════════════════════════════════════════════════
// realm.js — the browser surface the analysers use, for the Node build.
//
// Runs first inside the analysis thread of dist/loupe-mcp.js (see
// src/node/main.js), before the vendored libraries and every file of the
// page's bundle. It gives that code what the page gives it, so the same
// files run unchanged:
//
//   window / self      the thread's global object, as in a page.
//   document           an empty HTML document (src/node/dom.js) to build
//                      detached elements in; nothing is ever shown.
//   DOMParser, Node …  from src/node/dom.js.
//   localStorage       in memory, empty: built-in defaults, no user lists.
//   Worker             runs a worker bundle (YARA, indicator sweep,
//                      hashes) in this thread, behind the same message
//                      interface: `WorkerManager` spawns it from a blob:
//                      URL as in the page, messages are structured clones
//                      (transfers detach as they would), replies arrive on
//                      a later turn. The analysis thread as a whole is
//                      what the server isolates and bounds. The decoder
//                      pass runs in a thread of its own (`threads`, which
//                      main.js gives): a scan stuck in a regex blocks its
//                      thread, so `WorkerManager`'s deadline can only stop
//                      it there, and the report comes back with the rest
//                      of the analysis and a note that the decoders did
//                      not finish.
//   Blob / URL.createObjectURL   enough for `WorkerManager` to name a bundle.
//
//   Image / canvas     an `Image` that decodes PNG (src/node/png.js) and a
//                      2-D context that draws it and reads it back, which
//                      is what the QR decoder does. Other image formats
//                      fail to load, on a later turn as a broken image does
//                      in a browser; nothing else is drawn, so a PDF page
//                      is not rasterised. QR codes in those are therefore
//                      not decoded here; src/node/analyse.js declares that
//                      in the report it returns.
//
// `NodeRealm.install(workers, threads)` takes the worker bundles the build
// compiled (one function each, see scripts/build/node_bundle.py), and the
// bundles that run in a thread of their own (`threads[name]()` starts one:
// a node:worker_threads Worker this realm cannot make itself).
// ════════════════════════════════════════════════════════════════════════════

const NodeRealm = (() => {
  const g = globalThis;

  function memoryStorage() {
    const m = new Map();
    return {
      getItem: (k) => (m.has(String(k)) ? m.get(String(k)) : null),
      setItem: (k, v) => { m.set(String(k), String(v)); },
      removeItem: (k) => { m.delete(String(k)); },
      key: (i) => Array.from(m.keys())[i] ?? null,
      clear: () => m.clear(),
      get length() { return m.size; },
    };
  }

  // A worker bundle running on this thread. `factory(scope)` is the
  // bundle's code; it sets `scope.onmessage` and answers through
  // `scope.postMessage`.
  function workerClass(workers, blobs, threads) {
    return class LoupeNodeWorker {
      // Whether the bundle `name` runs on the calling thread (not in a
      // thread of its own): handing it a copy of a large buffer then only
      // costs memory (src/hashes.js hashes a large file in place instead).
      static sharesThread(name) { return !(threads && typeof threads[name] === 'function'); }

      constructor(url) {
        const blob = blobs.get(String(url));
        if (!blob) throw new Error('Worker: unknown script URL');
        const src = (blob._loupeParts || []).map(String).join('');
        this.onmessage = null;
        this.onerror = null;
        this._dead = false;
        this._thread = null;
        const named = /^\/\*loupe-worker:([a-z-]+)\*\/$/.exec(src);
        if (named && threads && typeof threads[named[1]] === 'function') {
          // A thread of its own: messages cross as structured clones,
          // `terminate()` stops it wherever it is.
          const t = threads[named[1]]();
          this._thread = t;
          t.on('message', (data) => {
            if (this._dead) return;
            if (data && data.__loupeWorkerError !== undefined) {
              if (typeof this.onerror === 'function') this.onerror({ message: String(data.__loupeWorkerError) });
            } else if (typeof this.onmessage === 'function') this.onmessage({ data });
          });
          t.on('error', (e) => { if (!this._dead && typeof this.onerror === 'function') this.onerror({ message: (e && e.message) || String(e), error: e }); });
          return;
        }
        const host = this;
        const scope = {
          onmessage: null,
          postMessage(data, transfer) {
            if (host._dead) return;
            const copy = structuredClone(data, { transfer: Array.isArray(transfer) ? transfer : [] });
            setImmediate(() => {
              if (!host._dead && typeof host.onmessage === 'function') host.onmessage({ data: copy });
            });
          },
          close() { host._dead = true; },
          addEventListener(type, fn) { if (type === 'message') scope.onmessage = fn; },
          removeEventListener() {},
        };
        this._scope = scope;
        const m = /^\/\*loupe-worker:([a-z-]+)\*\/$/.exec(src);
        if (m && typeof workers[m[1]] === 'function') {
          workers[m[1]](scope);
        } else if (src.trim() !== 'self.close();') {
          // WorkerManager's probe is the only other script it starts.
          throw new Error('Worker: script not available in this build');
        }
      }
      postMessage(data, transfer) {
        if (this._dead) return;
        if (this._thread) { this._thread.postMessage(data, Array.isArray(transfer) ? transfer : []); return; }
        const copy = structuredClone(data, { transfer: Array.isArray(transfer) ? transfer : [] });
        setImmediate(() => {
          if (this._dead) return;
          const fail = (e) => {
            if (!this._dead && typeof this.onerror === 'function') this.onerror({ message: (e && e.message) || String(e), error: e });
          };
          try {
            const r = typeof this._scope.onmessage === 'function' ? this._scope.onmessage({ data: copy }) : null;
            if (r && typeof r.then === 'function') r.then(null, fail);
          } catch (e) { fail(e); }
        });
      }
      terminate() {
        this._dead = true;
        if (this._thread) { const t = this._thread; this._thread = null; t.terminate(); }
      }
      addEventListener(type, fn) { if (type === 'message') this.onmessage = fn; else if (type === 'error') this.onerror = fn; }
      removeEventListener() {}
    };
  }

  // A Blob's bytes, from the parts it was made of.
  function bytesOf(blob) {
    const parts = blob._loupeAll || [];
    let n = 0;
    const views = parts.map((p) => {
      const v = typeof p === 'string' ? new TextEncoder().encode(p)
        : p instanceof ArrayBuffer ? new Uint8Array(p)
          : ArrayBuffer.isView(p) ? new Uint8Array(p.buffer, p.byteOffset, p.byteLength) : new Uint8Array(0);
      n += v.length;
      return v;
    });
    const out = new Uint8Array(n);
    let o = 0;
    for (const v of views) { out.set(v, o); o += v.length; }
    return out;
  }

  function canvas2d(canvas) {
    let px = null;
    const size = () => {
      const w = Math.max(0, canvas.width | 0);
      const h = Math.max(0, canvas.height | 0);
      if (!px || px.width !== w || px.height !== h) px = { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
      return px;
    };
    return {
      canvas,
      drawImage(img, dx, dy, dw, dh) {
        const src = img && img._loupePixels;
        if (!src) return;
        const dst = size();
        const x0 = Math.round(dx || 0), y0 = Math.round(dy || 0);
        const w = Math.round(dw === undefined ? src.width : dw);
        const h = Math.round(dh === undefined ? src.height : dh);
        for (let y = 0; y < h; y++) {
          const ty = y0 + y;
          if (ty < 0 || ty >= dst.height) continue;
          const sy = Math.min(src.height - 1, Math.floor(y * src.height / h));
          for (let x = 0; x < w; x++) {
            const tx = x0 + x;
            if (tx < 0 || tx >= dst.width) continue;
            const sx = Math.min(src.width - 1, Math.floor(x * src.width / w));
            const si = (sy * src.width + sx) * 4;
            const di = (ty * dst.width + tx) * 4;
            dst.data[di] = src.data[si]; dst.data[di + 1] = src.data[si + 1];
            dst.data[di + 2] = src.data[si + 2]; dst.data[di + 3] = src.data[si + 3];
          }
        }
      },
      getImageData(sx, sy, sw, sh) {
        const src = size();
        const out = new Uint8ClampedArray(Math.max(0, sw * sh * 4));
        for (let y = 0; y < sh; y++) {
          const ry = sy + y;
          if (ry < 0 || ry >= src.height) continue;
          for (let x = 0; x < sw; x++) {
            const rx = sx + x;
            if (rx < 0 || rx >= src.width) continue;
            out.set(src.data.subarray((ry * src.width + rx) * 4, (ry * src.width + rx) * 4 + 4), (y * sw + x) * 4);
          }
        }
        return { width: sw, height: sh, data: out };
      },
    };
  }

  function latin1(ab) {
    const u8 = new Uint8Array(ab);
    let out = '';
    for (let i = 0; i < u8.length; i += 0x8000) out += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return out;
  }

  function install(workers, threads) {
    const blobs = new Map();
    let nextUrl = 0;

    g.window = g;
    g.self = g;
    const doc = NodeDom.createDocument();
    g.document = doc;
    g.DOMParser = NodeDom.DOMParser;
    g.Node = NodeDom.Node;
    g.Element = NodeDom.Element;
    g.HTMLElement = NodeDom.Element;
    g.Text = NodeDom.Text;
    g.Document = NodeDom.Document;
    g.DocumentFragment = NodeDom.DocumentFragment;
    Object.assign(NodeDom.Node, {
      ELEMENT_NODE: 1, ATTRIBUTE_NODE: 2, TEXT_NODE: 3, CDATA_SECTION_NODE: 4, PROCESSING_INSTRUCTION_NODE: 7,
      COMMENT_NODE: 8, DOCUMENT_NODE: 9, DOCUMENT_TYPE_NODE: 10, DOCUMENT_FRAGMENT_NODE: 11,
    });
    g.NodeFilter = { SHOW_ALL: 0xFFFFFFFF, SHOW_ELEMENT: 1, SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2, FILTER_SKIP: 3 };
    g.CSS = { escape: (s) => String(s).replace(/[^A-Za-z0-9_-]/g, c => '\\' + c) };
    g.location = { protocol: 'file:', href: 'file:///loupe', origin: 'null', host: '', hostname: '', pathname: '/loupe', search: '', hash: '' };
    g.localStorage = memoryStorage(); // loupe-allow:safe-storage — this provides it
    g.sessionStorage = memoryStorage();
    g.innerWidth = 1280;
    g.innerHeight = 800;
    g.devicePixelRatio = 1;
    g.addEventListener = () => {};
    g.removeEventListener = () => {};
    g.dispatchEvent = () => true;
    g.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
    g.getComputedStyle = () => ({ getPropertyValue: () => '' });
    g.requestAnimationFrame = (cb) => setTimeout(() => cb(performance.now()), 0);
    g.cancelAnimationFrame = (id) => clearTimeout(id);
    g.requestIdleCallback = (cb) => setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 50 }), 0);
    g.cancelIdleCallback = (id) => clearTimeout(id);
    // An image element that decodes PNG (src/node/png.js) and nothing
    // else. It loads, or fails, on a later turn, as a browser's would.
    g.Image = class Image {
      constructor() { this.onload = null; this.onerror = null; this.width = 0; this.height = 0; this.naturalWidth = 0; this.naturalHeight = 0; this._src = ''; this._loupePixels = null; }
      get src() { return this._src; }
      set src(v) {
        this._src = String(v);
        setTimeout(() => {
          const blob = blobs.get(this._src);
          const px = blob ? NodePng.decode(bytesOf(blob)) : null;
          if (px) {
            this._loupePixels = px;
            this.width = this.naturalWidth = px.width;
            this.height = this.naturalHeight = px.height;
            if (typeof this.onload === 'function') this.onload();
          } else if (typeof this.onerror === 'function') this.onerror(new Error('cannot decode this image'));
        }, 0);
      }
    };
    // A 2-D context that can draw a decoded image and read its pixels back
    // (what src/qr-decoder.js does). It draws nothing else.
    NodeDom.Element.prototype.getContext = function getContext(kind) {
      if (this.localName !== 'canvas' || kind !== '2d') return null;
      if (!this._loupeCtx) this._loupeCtx = canvas2d(this);
      return this._loupeCtx;
    };
    g.confirm = () => false;
    g.confirm = () => false;
    g.alert = () => {};

    // Blob that remembers its parts, so a worker can be told which bundle
    // it runs; URLs for blobs live in this map only.
    const NodeBlob = g.Blob;
    class LoupeBlob extends NodeBlob {
      constructor(parts, opts) {
        super(parts || [], opts);
        this._loupeAll = Array.isArray(parts) ? parts.slice() : [];
        this._loupeParts = this._loupeAll.filter(p => typeof p === 'string');
      }
    }
    g.Blob = LoupeBlob;
    g.URL.createObjectURL = (blob) => {
      const url = 'blob:loupe/' + (++nextUrl);
      blobs.set(url, blob);
      return url;
    };
    g.URL.revokeObjectURL = (url) => { blobs.delete(String(url)); };
    g.Worker = workerClass(workers || {}, blobs, threads || null);

    // FileReader over Blob's own readers.
    g.FileReader = class FileReader {
      constructor() { this.result = null; this.error = null; this.onload = null; this.onerror = null; this.onloadend = null; this.readyState = 0; }
      _run(p) {
        this.readyState = 1;
        p.then((r) => {
          this.result = r; this.readyState = 2;
          if (this.onload) this.onload({ target: this });
          if (this.onloadend) this.onloadend({ target: this });
        }, (e) => {
          this.error = e; this.readyState = 2;
          if (this.onerror) this.onerror({ target: this });
          if (this.onloadend) this.onloadend({ target: this });
        });
      }
      readAsArrayBuffer(b) { this._run(b.arrayBuffer()); }
      readAsText(b) { this._run(b.text()); }
      readAsDataURL(b) {
        this._run(b.arrayBuffer().then(ab => 'data:' + (b.type || 'application/octet-stream') + ';base64,' + btoa(latin1(ab))));
      }
      readAsBinaryString(b) { this._run(b.arrayBuffer().then(latin1)); }
      abort() {}
    };
  }

  return Object.freeze({ install });
})();
