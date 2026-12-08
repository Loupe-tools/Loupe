'use strict';
// ════════════════════════════════════════════════════════════════════════════
// exe-wrappers-view.js — the wrapper card of a PE, ELF or Mach-O view: which
// wrapper the program is (src/exe-wrappers.js) — installer, self-extractor,
// packer, runtime bundle, compiled script, toolchain — its version, the
// evidence, where its payload is, and whether it was unpacked and why.
// Reads `findings.exeInfo.wrappers`; analyses nothing.
//
//   ExeWrappersView.section(wrappers, r, opts)   the card, built with the
//       host renderer's helpers (`r._renderSection`, `r._buildTable`) when
//       it has them; `opts.overLimit` ({ size, cap, format }) for a program
//       over its size limit, read for its headers and wrapper only.
//
// Text from the file goes in through textContent only.
// ════════════════════════════════════════════════════════════════════════════

const ExeWrappersView = (() => {
  const fmt = (n) => (typeof n === 'number' && Number.isFinite(n) ? n.toLocaleString('en-US') : '—');
  const UNPACKED = { yes: 'yes', partly: 'partly', no: 'no' };

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function table(r, rows) {
    if (r && typeof r._buildTable === 'function') return r._buildTable(['Field', 'Value'], rows);
    const t = el('table', 'pe-table');
    const body = el('tbody');
    for (const [k, v] of rows) {
      const tr = el('tr');
      tr.appendChild(el('td', null, k));
      tr.appendChild(el('td', null, v));
      body.appendChild(tr);
    }
    t.appendChild(body);
    return t;
  }

  // The rows of one hit (the same fields the report's `wrapper` group has).
  function rows(h) {
    const out = [['Kind', h.label + ' (' + h.kind + ', ' + h.family + ')']];
    if (h.version) out.push(['Version', h.version]);
    if (h.evidence && h.evidence.length) out.push(['Evidence', h.evidence.join('; ')]);
    if (h.payload) {
      const p = h.payload;
      out.push(['Payload', (p.method ? p.method + ', ' : '') + fmt(p.size) + ' bytes at byte ' + fmt(p.offset)]);
    }
    if (h.unpacked) out.push(['Unpacked', UNPACKED[h.unpacked] || h.unpacked]);
    if (h.why) out.push(['Why', h.why]);
    for (const [k, v] of h.info || []) out.push([k, v]);
    if (h.factsTitle) out.push(['Facts', 'see "' + h.factsTitle + '"']);
    return out;
  }

  function section(wrappers, r, opts) {
    const list = Array.isArray(wrappers) ? wrappers : [];
    const over = opts && opts.overLimit;
    if (!list.length && !over) return null;
    const box = el('div');
    if (over) {
      box.appendChild(el('div', 'pe-rich-info', 'This ' + over.label + ' is ' + fmt(over.size) + ' bytes, over the ' + fmt(over.cap) + '-byte limit for its format: only its headers and its wrapper were read, from a bounded slice. The rest of it was not analysed.'));
      if (Array.isArray(over.notLookedFor) && over.notLookedFor.length) box.appendChild(el('div', 'pe-rich-info', 'Not looked for in a bounded read: ' + over.notLookedFor.join(', ') + '.'));
    }
    if (!list.length) box.appendChild(el('div', 'pe-rich-info', 'No wrapper was recognised in what was read.'));
    for (const h of list) {
      const head = el('div', 'pe-rich-info');
      head.appendChild(el('strong', null, h.label + (h.version ? ' ' + h.version : '')));
      box.appendChild(head);
      box.appendChild(table(r, rows(h)));
    }
    const title = '🧰 Wrapper' + (list.length === 1 ? ': ' + list[0].label : list.length ? 's (' + list.length + ')' : '');
    if (r && typeof r._renderSection === 'function') return r._renderSection(title, box, 0);
    const d = el('details', 'pe-section');
    d.open = true;
    d.appendChild(el('summary', null, title));
    d.appendChild(box);
    return d;
  }

  // The view of a program over its size limit: a banner and the card.
  function overLimitView(findings) {
    const x = (findings && findings.exeInfo) || {};
    const o = x.overLimit || {};
    const wrap = el('div', 'pe-view');
    const banner = el('div', 'doc-extraction-banner');
    banner.appendChild(el('strong', null, o.label + ' — over the size limit'));
    const names = (x.wrappers || []).map(w => w.label + (w.version ? ' ' + w.version : ''));
    if (names.length) banner.appendChild(el('span', 'doc-meta-tag', names.join(', ')));
    banner.appendChild(el('span', 'doc-meta-tag', fmt(o.size) + ' bytes'));
    wrap.appendChild(banner);
    const card = section(x.wrappers, null, { overLimit: o });
    if (card) wrap.appendChild(card);
    wrap._rawText = lfNormalize('');
    return wrap;
  }

  return Object.freeze({ section, rows, overLimitView });
})();

if (typeof window !== 'undefined') window.ExeWrappersView = ExeWrappersView;
