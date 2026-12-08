// nicelist-annotate.js — single canonical place that tags IOC refs with
// `_nicelisted` / `_nicelistSource` against the Default Nicelist
// (`isNicelisted`) and the user's custom nicelists (`_NicelistUser.match`).
//
// Why this file exists
// --------------------
// Historically the tagging only happened inside `_renderSidebar` (in
// `app-sidebar.js`), so the IOC sidebar correctly demoted nicelisted rows
// — but every downstream consumer that bypassed the sidebar (Copy
// Analysis Summary, STIX bundle, MISP event, IOC CSV) saw the
// un-annotated `findings.externalRefs` array and shipped CDN / Microsoft
// telemetry / Google Fonts hostnames into the analyst's TIP.
//
// Lifting the tagging here gives every consumer a single source of truth:
//   • `app-load.js` calls `annotateNicelist(this.findings)` exactly once
//     after the renderer's `analyzeForSecurity()` resolves (and once
//     more on the deferred-IOC merge path that runs after the IOC worker
//     completes — see `_patchIocFindingsFromWorker`).
//   • `app-sidebar.js` no longer recomputes the tags; it just reads the
//     fields that this helper sets. (A defensive recompute is kept for
//     safety so `_renderSidebar` still works when called against a
//     findings object that bypassed `_loadFile`.)
//   • `app-ui.js` `_collectIocs` carries the tags through into the IOC
//     export pipeline (CSV columns, STIX `confidence:25` + label, MISP
//     `to_ids:'0'` + comment).
//   • the Summary (`App._buildAnalysisText`, src/report-markdown.js)
//     honours the `loupe_summary_include_nicelisted` setting (`group` |
//     `omit` | `inline`).
//
// Contract
// --------
// `annotateNicelist(findings)` walks `findings.externalRefs` and
// `findings.interestingStrings` (the same two arrays the sidebar IOC
// section unions) and sets two fields on each entry:
//
//   • `_nicelisted`     — boolean (always set; never undefined)
//   • `_nicelistSource` — string | null
//                         'Default Nicelist' for built-in matches, or
//                         the user-list display name returned by
//                         `_NicelistUser.match` for user lists. `null`
//                         when `_nicelisted === false`.
//
// Idempotent: calling twice on the same findings is safe and cheap. The
// helper does NOT mutate `findings.detections`, `findings.modules`, or
// any other field.
//
// Detection-type refs (IOC.YARA / IOC.PATTERN / IOC.INFO) are skipped
// because they're not user-suppressible IOCs — they're rule hits and
// rendering hints.

(function () {
  'use strict';

  // We intentionally check IOC type strings directly (matches the same
  // pattern used inside `nicelist.js` itself — see comment there for why
  // string-equality against the constants in `constants.js` is fine).
  const _SKIP_TYPES = new Set(['YARA', 'Pattern', 'Info']);

  function _annotateRef(r) {
    if (!r || !r.url || !r.type) {
      if (r) { r._nicelisted = false; r._nicelistSource = null; }
      return;
    }
    if (_SKIP_TYPES.has(r.type)) {
      r._nicelisted = false;
      r._nicelistSource = null;
      return;
    }
    let source = null;
    if (typeof isNicelisted === 'function' && isNicelisted(r.url, r.type)) {
      source = 'Default Nicelist';
    } else if (typeof _NicelistUser !== 'undefined'
               && _NicelistUser
               && typeof _NicelistUser.match === 'function') {
      const userHit = _NicelistUser.match(r.url, r.type);
      if (userHit) source = userHit;
    }
    if (source) {
      r._nicelisted = true;
      r._nicelistSource = source;
    } else {
      r._nicelisted = false;
      r._nicelistSource = null;
    }
  }

  /**
   * Annotate every IOC ref in `findings` in place. Safe to call multiple
   * times. Returns `findings` (so callers can chain if they like).
   *
   * @param {object} findings  Object with `externalRefs` and / or
   *                           `interestingStrings` arrays. Either may be
   *                           absent or empty — the helper is tolerant
   *                           of partial findings (e.g. registry-dispatch
   *                           pre-decode shape).
   * @returns {object} same findings object
   */
  function annotateNicelist(findings) {
    if (!findings) return findings;
    const refs = findings.externalRefs;
    if (Array.isArray(refs)) {
      for (let i = 0; i < refs.length; i++) _annotateRef(refs[i]);
    }
    const strs = findings.interestingStrings;
    if (Array.isArray(strs)) {
      for (let i = 0; i < strs.length; i++) _annotateRef(strs[i]);
    }
    _inheritDerived(findings);
    return findings;
  }

  // A domain Loupe derived from URLs (`derived from URL`) is nicelisted
  // when every URL it can have been derived from is: `microsoft.com` out
  // of a nicelisted `schemas.microsoft.com` URL is not an indicator of its
  // own, and it stays one when any URL on it or under it is not
  // nicelisted. Hosts are compared as names: lower case, without the
  // trailing dot a resolver ignores (`login.microsoft.com.`), the whole
  // host whatever its length or number of labels. Each URL's host is
  // looked at only in its last characters, as long as the longest derived
  // domain, so the work is linear in the rows.
  function _inheritDerived(findings) {
    const all = [].concat(findings.externalRefs || [], findings.interestingStrings || []);
    const name = (h) => {
      const t = String(h).toLowerCase();
      let end = t.length;
      while (end > 0 && t.charCodeAt(end - 1) === 0x2E) end--;
      return t.slice(0, end);
    };
    const derived = all.filter(r => r && r.type === 'Domain' && !r._nicelisted && r.note === 'derived from URL' && typeof r.url === 'string');
    if (!derived.length) return;
    const want = new Map();
    const lens = new Set();
    let longest = 0;
    for (const d of derived) {
      const n = name(d.url);
      if (!n) continue;
      want.set(n, { source: null, other: false });
      lens.add(n.length);
      if (n.length > longest) longest = n.length;
    }
    for (const u of all) {
      if (!u || u.type !== 'URL' || typeof u.url !== 'string') continue;
      const m = /^[a-z][a-z0-9+.-]{0,30}:\/\/(?:[^/?#@]*@)?([^/?#:@]+)/i.exec(u.url);
      if (!m) continue;
      const host = name(m[1]);
      // The host itself and each parent name within its last `longest`
      // characters.
      const from = Math.max(0, host.length - longest);
      for (let i = from; i < host.length; i++) {
        if ((i !== 0 && host.charCodeAt(i - 1) !== 0x2E) || !lens.has(host.length - i)) continue;
        const e = want.get(host.slice(i));
        if (!e) continue;
        if (u._nicelisted) e.source = e.source || u._nicelistSource;
        else e.other = true;
      }
    }
    for (const d of derived) {
      const e = want.get(name(d.url));
      if (e && e.source && !e.other) {
        d._nicelisted = true;
        d._nicelistSource = e.source;
      }
    }
  }

  // Expose on window/globalThis (concatenated-globals architecture; see
  // AGENTS.md).
  if (typeof window !== 'undefined') {
    window.annotateNicelist = annotateNicelist;
  } else if (typeof globalThis !== 'undefined') {
    globalThis.annotateNicelist = annotateNicelist;
  }
})();
