# IOC conventions

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

## IOC entry shape

On-wire shape pushed by `pushIOC()` (same regardless of bucket):

```js
{
  type: IOC.URL,             // IOC.* constant
  url: '<value>',            // historical name; sidebar reads .url for any type
  severity: 'info'|'medium'|'high'|'critical',
  note?: string,
  _highlightText?: string,   // click-to-focus target; defaults to .url
  _sourceOffset?, _sourceLength?,
  _decodedFrom?, _encodedFinding?, ...
}
```

See [IOC Push Helpers & Checklist](#ioc-push-helpers--checklist) for
the helper API and sibling-emission rules.

## IOC Push Helpers & Checklist

Two helpers in `src/constants.js`:

- **`pushIOC(findings, {type, value, severity?, highlightText?, note?, bucket?})`**
  — canonical IOC row into `interestingStrings` (or `externalRefs`
  via `bucket: 'externalRefs'`). Pins wire shape; auto-emits sibling
  `IOC.DOMAIN` for URL pushes via `tldts`, plus `IOC.IP` for embedded
  literals and `IOC.PATTERN` for punycode/IDN homoglyphs. Pass
  `_noDomainSibling: true` if you've already emitted a manual domain.
- **`emitUrlSiblings(findings, url, bucket?)`** — the sibling-derivation
  half of `pushIOC`, factored out so host-side code paths that receive
  URL rows produced by the worker-bundled `extractInterestingStringsCore`
  (which runs tldts-free by design) can retroactively emit the same
  sibling set. Any new async path that merges worker-produced URL rows
  into `findings.interestingStrings` MUST call `App._backfillUrlSiblings`
  (or `emitUrlSiblings` directly) on the fresh rows — otherwise URL-only
  IOCs arrive without the expected `IOC.DOMAIN` / IP-literal / punycode
  / abuse-suffix siblings. The three existing call sites are all in
  `src/app/app-load.js` (sync shim, worker success, worker fallback).
- **`mirrorMetadataIOCs(findings, {metadataKey: IOC.TYPE, ...}, opts?)`**
  — the sidebar table is fed only from `externalRefs +
  interestingStrings`; values living only on `findings.metadata` never
  reach the pivot list. Mirror **pivot** fields (hashes, paths, GUIDs,
  MAC, emails, cert fingerprints); **not** attribution fluff
  (`CompanyName`, `FileDescription`, `ProductName`, `SubjectName`).
- **`dedupeHostPivots(findings)`** — collapses redundant `IOC.HOSTNAME`
  rows that duplicate an existing URL or DOMAIN pivot for the same host
  at equal-or-lower severity. Runs centrally at the end of
  `App._loadFile` (after every renderer + encoded-content merge has
  landed). `IOC.URL` and `IOC.DOMAIN` rows are never collapsed — they
  are complementary pivots (endpoint vs registrable-domain rollup).
  HOSTNAME rows whose severity EXCEEDS any covering URL/DOMAIN row
  survive. Structured-source HOSTNAMEs with no URL/DOMAIN overlap (cert
  Subject CN, EVTX machine name, LNK tracker, plist machine ID) always
  survive.
- **`hasUnresolvedSentinel(value)`** — gate for partially-resolved
  decoder cleartext. AppleScript / cmd / bash obfuscation decoders
  embed `⟨unresolved:NAME⟩`, `⟨VAR:~start,length⟩`, and `⟨…⟩`
  placeholders (U+27E8 / U+27E9 — mathematical angle brackets) for
  operands the resolver couldn't fill. These markers are load-bearing
  in the Deobfuscation viewer — they communicate "static prefix known,
  runtime tail unknown" to the analyst — but must never land in the
  IOC sidebar. A URL like `https://⟨unresolved:__iunw9unf⟩/` is not a
  real pivot: the unresolved span, by definition, isn't
  fetch-reachable. Drop the whole row (rather than stripping the
  sentinel) so the uncertainty signal is preserved where it belongs
  (on the Deobfuscation card). Canonical gate sites:
  `src/decoders/ioc-extract.js::_extractIOCsFromDecoded` (inside the
  `add()` helper),
  `src/app/app-load.js::_mergeEncodedFindingIocs` (final chokepoint
  before host-side buckets), and every decoder-local site that
  interpolates a resolved value into a `_patternIocs` / PATTERN-label
  string (see `src/decoders/cmd-obfuscation.js::_processCommandObfuscation`,
  `src/decoders/applescript-obfuscation.js` `dynamicFetchUrls` loop).

## HOSTNAME vs DOMAIN — IOC taxonomy

- **`IOC.DOMAIN`** — a registrable (public-suffix + 1) pivot.
  Auto-derived from every URL push via `emitUrlSiblings`. Also emitted
  directly by renderers whose bare-domain extractors scan for dotted
  identifiers and hand them to `pushBareDomain` for tldts-backed
  validation (osascript, plist). `pushBareDomain` replaced the earlier
  hardcoded TLD whitelist regex (`com|net|org|io|xyz|info|biz|ru|cn|tk|
  top|cc|pw`) that silently dropped `.pro`, `.lol`, `.app`, `.dev`,
  `.shop`, `.online`, country TLDs, and every other legitimate public
  suffix; tldts knows them all. The helper mirrors `emitUrlSiblings`'
  punycode + abuse-suffix PATTERN flagging so bare-domain pushes get
  the same sidebar signals as URL-derived ones. The canonical type for
  "this file references a domain worth pivoting on" — used by Summary,
  STIX, MISP, threat-intel enrichment.
- **`IOC.HOSTNAME`** — a host reference from structured metadata where
  the bare host is the primary artefact, NOT a URL pivot. Canonical
  emitters:
  - x509 Subject CN / SAN DNS entries (non-URL forms).
  - EVTX `System.Computer` / `UserData` machine-name fields.
  - LNK TrackerDataBlock `machineID`.
  - plist machine / host identity keys (non-URL).
  When unsure, prefer `IOC.DOMAIN` — `dedupeHostPivots` will collapse
  `IOC.HOSTNAME` rows whose values duplicate an existing URL/DOMAIN,
  so mis-typing defaults to "eventually corrected" rather than
  "silently duplicated in the IOC table."

## Encoded-content IOC merge

`App.prototype._mergeEncodedFindingIocs(ef, analysisText)` is the
single chokepoint for merging an `encoded-content` finding's `iocs[]`
array into the host-side `findings.externalRefs` /
`findings.interestingStrings` buckets:

- Routes detection types (`IOC.PATTERN`, `IOC.YARA`, `IOC.INFO`) to
  `externalRefs`; everything else (URL, DOMAIN, IP, EMAIL, FILE_PATH,
  …) to `interestingStrings`.
- Cross-bucket dedupe by `{type, url}` — a plaintext-extracted URL and
  a decoded-payload URL of the same value collapse into one row at the
  escalated severity.
- Monotonic severity escalation (`info < medium < high < critical` —
  never downgraded).
- Stamps a technique-scoped `note` (`Detected in <ef.technique>` or
  `Detected via <ef.chain>`) when the existing row had no prior note.
- Back-refs `_encodedFinding` / `_decodedFrom` stamped for normal
  findings (for cross-flash sidebar↔card linking); skipped for
  detection-only sentinels which have no card.

New encoded-content pipelines must call this helper rather than
hand-rolling a merge — bypassing it reintroduces the duplicate-URL /
dropped-severity / missing-sibling regressions that motivated its
extraction. See `src/app/app-load.js` for the canonical call site.

Push checklist:

1. `type` is always an `IOC.*` constant.
2. Severity defaults to `IOC_CANONICAL_SEVERITY[type]`; escalate up
   only.
3. Carry `_highlightText`; never raw offsets into synthetic buffers.
4. Cap large IOC lists with an `IOC.INFO` truncation marker whose
   `url:` field explains the reason and the cap.
5. Mirror every `Detection` into `externalRefs` as `IOC.PATTERN` —
   without this a detection shows in the banner but is invisible to
   Summary / Share / STIX / MISP:
   ```js
   findings.externalRefs = findings.detections.map(d => ({
     type: IOC.PATTERN,
     url: `${d.name} — ${d.description}`,
     severity: d.severity
   }));
   ```
6. Every IOC must be click-to-focus navigable —
   `container._rawText`, `_showSourcePane()`, or a custom handler.
7. Generic text extraction is capped per-type
   (`_extractInterestingStrings`, `PER_TYPE_CAP = 400`); drops surface
   via `findings._iocTruncation`. Renderer-seeded IOCs are exempt —
   renderers own their own caps via item 4.

## Nicelist tagging — read tags, don't recompute

`annotateNicelist(findings)` (`src/nicelist-annotate.js`) is the sole
stamper of `_nicelisted` / `_nicelistSource` on
`externalRefs` / `interestingStrings`, called once at the end of
`_loadFile` so every consumer (sidebar, Summary, STIX, MISP, CSV) sees
the same view. Renderers must **not** read or set these flags; to
suppress a benign hostname, add an entry to `src/nicelist.js`. Export
consumers re-call `annotateNicelist` defensively (guarded on
`typeof r._nicelisted === 'undefined'`) so synthetic findings still
get tagged.
