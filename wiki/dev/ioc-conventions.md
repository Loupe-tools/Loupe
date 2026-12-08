# IOC conventions

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

How code emits an [indicator](../features/glossary.md) (IOC) or a detection, so that the sidebar, the Summary and the exports get the same row. What a user sees of them is on [IOC extraction](../features/ioc-extraction.md).

```mermaid
flowchart LR
    renderer["A renderer<br/>pushIOC"] --> rows["Rows on findings:<br/>interestingStrings,<br/>externalRefs"]
    sweep["The text sweep"] -- "_backfillUrlSiblings" --> rows
    decoder["A decoder:<br/>iocs on its finding"] -- "_mergeEncodedFindingIocs" --> rows
    rows --> tidy["Repeated hosts dropped,<br/>nicelist tags set"]
    tidy --> out["Sidebar, Summary,<br/>exports"]
```

## IOC entry shape

A row has one shape in both lists of `findings`: `interestingStrings`, the default, and `externalRefs` (`bucket: 'externalRefs'`). The sidebar shows both.

| Field | `pushIOC` option | Meaning |
|---|---|---|
| `type` | `type` | An `IOC.*` constant |
| `url` | `value` | The value, whatever the type. The name is historical. |
| `severity` | `severity` | `info`, `low`, `medium`, `high` or `critical`. Left out: `IOC_CANONICAL_SEVERITY[type]`. |
| `note` | `note` | A few words of context |
| `_highlightText` | `highlightText` | The text click-to-focus looks for. Left out: `url`. |
| `_sourceOffset`, `_sourceLength` | `sourceOffset`, `sourceLength` | Where the value is in the view's `_rawText`. Set both. |
| `_decodedFrom`, `_encodedFinding` | None: [the merge](#encoded-content-ioc-merge) sets them | The decoded layer the row came from |

```js
pushIOC(f, { type: IOC.URL, value: 'https://a.b.example.co.uk/x' });
// f.interestingStrings now holds the URL and its sibling:
//   { type: IOC.URL,    url: 'https://a.b.example.co.uk/x', severity: 'info' }
//   { type: IOC.DOMAIN, url: 'example.co.uk', severity: 'info', note: 'derived from URL' }

// A detection goes to f.externalRefs.
pushIOC(f, { type: IOC.PATTERN, value: 'Runs a command when opened',
             severity: 'medium', bucket: 'externalRefs' });
```

## IOC Push Helpers & Checklist

The helpers are in `src/constants.js`, except where a row names another file.

| Helper | Use it to |
|---|---|
| `pushIOC(findings, opts)` | Push one row. It fills the default severity and adds a URL's sibling rows. |
| `pushBareDomain(findings, value, opts?)` | Push a domain found without a URL. It keeps a registrable domain only, and flags a punycode or disposable host. |
| `mirrorMetadataIOCs(findings, { key: IOC.TYPE }, opts?)` | Copy values of `findings.metadata` into rows: the sidebar's table never reads `metadata` |
| `mirrorDetectionsToExternalRefs(findings)` in `src/renderer-helpers.js` | Copy `findings.detections` into `externalRefs` as `IOC.PATTERN` rows |

A URL pushed with `pushIOC` gets sibling rows in the same list:

| Sibling | When | Severity |
|---|---|---|
| `IOC.DOMAIN`: the registrable domain | The host has one | `info` |
| `IOC.IP`: the address | The host is an IP address | `medium` |
| `IOC.PATTERN`: `Punycode/IDN host: …` | A label of the host starts with `xn--` | `medium` |

Push checklist:

1. **Push with `pushIOC()`, and `type` is an `IOC.*` constant.** Never `.push(` onto `interestingStrings` or `externalRefs`, never a string such as `'url'`. Gates: `pushioc-only`, `renderer-ioc`, `bare-ioc-types`.
2. **Severity defaults to `IOC_CANONICAL_SEVERITY[type]`.** Pass one only to go above it.
3. **Carry `_highlightText`**, the text as the view shows it. Never pass an offset into a buffer that is not the view's `_rawText`.
4. **Cap a long list**, and say so with one `IOC.INFO` row whose value gives the cap and the reason.
5. **Mirror every detection into `externalRefs` as `IOC.PATTERN`.** One that is only on `findings.detections` is invisible to the verdict, the Summary and the STIX and MISP exports. Push it with `bucket: 'externalRefs'`, or call `mirrorDetectionsToExternalRefs`; the `renderer-ioc` gate rejects `externalRefs = detections.map(…)`.
6. **Every row is click-to-focus navigable**: `container._rawText`, `_showSourcePane()` or a handler of your own ([Click-to-highlight hooks](renderer-contract.md#click-to-highlight-hooks)).
7. **The text sweep keeps 400 rows of each type** (`PER_TYPE_CAP` in `src/ioc-extract.js`) and counts the rest on `findings._iocTruncation`. A renderer's own rows are not capped: rule 4 is yours.
8. **`_noDomainSibling: true` on a URL push skips its sibling rows.** Pass it when you have already pushed the URL's domain yourself.
9. **Mirror what an investigator searches for, not attribution.** Hashes, paths, GUIDs, MAC addresses, emails and certificate fingerprints go through `mirrorMetadataIOCs`; `CompanyName`, `FileDescription`, `ProductName` and `SubjectName` stay in `metadata`.
10. **The sweep's URL rows arrive without siblings.** A new path that adds them to `findings.interestingStrings` calls `App._backfillUrlSiblings(rows)` (`src/app/app-load.js`), or `emitUrlSiblings(findings, url)` for each.

## HOSTNAME vs DOMAIN — IOC taxonomy

| Type | What it is | Who emits it |
|---|---|---|
| `IOC.DOMAIN` | A registrable domain: the type for a domain worth searching for | Every URL push; `pushBareDomain`, for a domain that stands alone in text |
| `IOC.HOSTNAME` | A host name from a structured field, where the bare host is the artefact | A certificate's Subject CN and SAN DNS names, an EVTX machine name, a shortcut's tracker machine ID |

1. **A registrable domain is `IOC.DOMAIN`, never `IOC.HOSTNAME`.** When unsure, use `IOC.DOMAIN`.
2. **A bare domain goes through `pushBareDomain`**, never a regex with a list of TLDs: the public-suffix list knows them all.
3. **Leave duplicates to `dedupeHostPivots(findings)`** (`src/constants.js`). `App._loadFile` and the contents scan call it once the renderer's and the decoders' rows are in.

It drops an `IOC.HOSTNAME` row when a URL or a domain row names the same host at the same or a higher severity. Every other row stays.

## Encoded-content IOC merge

The rows of a decoded layer (`iocs[]` on its finding) reach `findings` through one function, never by hand: `App._mergeEncodedFindingIocs(ef, analysisText)` in `src/app/app-load.js`.

1. **A decoder never pushes.** In `src/decoders/` there is no `pushIOC()` and no `.push(` onto a list of `findings`: a decoder returns `{ type, url, severity }` rows on its finding. Gate: `decoder-ioc`.
2. **Only `src/app/app-load.js` uses the function.** Other code calls `App._mergeEncodedContent(list, analysisText)`, as the contents scan does. Gate: `decoder-ioc`.

What the merge gives each row:

- **The right list.** `IOC.PATTERN`, `IOC.YARA` and `IOC.INFO` go to `externalRefs`, every other type to `interestingStrings`.
- **No duplicate.** A row with the same type and value in either list is reused, and its severity goes up, never down. A new row is pushed with `pushIOC()`.
- **A note**, if it has none: `Detected in <technique>` or `Detected via <chain>`.
- **A link to its card in the Deobfuscation section**: `_encodedFinding` and `_decodedFrom`.

### Placeholders in decoded text

A script decoder marks a part it could not work out with a placeholder between `⟨` and `⟩` (U+27E8, U+27E9), such as `⟨unresolved:NAME⟩`. Its card in the **Deobfuscation** section shows it. An indicator must never hold one: nobody can search for `https://⟨unresolved:x⟩/`.

1. **Drop the whole row; never strip the placeholder.** The **Deobfuscation** card keeps the partial text.
2. **Check `hasUnresolvedSentinel(value)` (`src/constants.js`) wherever a row is built from decoded text**, a label that quotes a decoded value included. `pushIOC()`, `pushBareDomain()` and the merge check again.
3. **In a decoder, build `_patternIocs` with `DecoderIoc.pattern()` or `DecoderIoc.patternList()`** (`src/decoder-ioc.js`), which make that check. Gate: `decoder-ioc`.

## Nicelist tagging — read tags, don't recompute

`annotateNicelist(findings)` in `src/nicelist-annotate.js` is the only code that sets `_nicelisted` and `_nicelistSource`, on the rows of both lists. `App._loadFile` calls it before it paints the sidebar, so the sidebar, the Summary and the exports agree on what a [nicelist](../features/ioc-extraction.md#nicelists) names.

1. **A renderer never reads or sets the two fields.**
2. **To mark a host as harmless, add it to `src/nicelist.js`.**
3. **A consumer reads the tags; it never matches against the nicelists itself.** One that may get findings that skipped the load calls `annotateNicelist` first when a row's `_nicelisted` is `undefined`, as the Summary and the exports do.
