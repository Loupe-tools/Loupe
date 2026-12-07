# 📤 Exports

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Loupe consolidates every "get this analysis out of the browser" action into a single **Export** dropdown in the viewer toolbar. Every export is generated entirely client-side — no network calls, no third-party services. The dropdown sits next to the one-shot **Summarize** button, which handles the plaintext / Markdown analysis report.

**Save raw file is the only true download in the dropdown — every other action writes to the clipboard** so your one-click flow is "Export → paste into ticket / TIP / jq pipeline".

## Format × contents matrix

Columns are export formats; rows are the sections of the analysis. A ✅ means the export carries that data; a blank cell means it's deliberately omitted because the target format has no idiomatic slot for it.

| Content section              | Summarize (clipboard) | IOCs JSON (clipboard) | IOCs CSV (clipboard) | STIX 2.1 bundle (clipboard) | MISP event (clipboard) | Report JSON (clipboard) |
|------------------------------|:-------------------:|:---------------------:|:--------------------:|:---------------------------:|:----------------------:|:----------------------:|
| File metadata (name, size, type) | ✅              | ✅                    |                      | ✅ (file SCO)               | ✅ (filename attr)     | ✅                     |
| File hashes (MD5 / SHA-1 / SHA-256) | ✅             | ✅                    |                      | ✅ (file SCO)               | ✅ (md5 / sha1 / sha256 attrs) | ✅ (and SHA-256 of each file inside) |
| Risk level + summary          | ✅                  |                       |                      | ✅ (report desc)            | ✅ (threat_level_id + tag) | ✅ (per file, with what put it there) |
| YARA / pattern detections     | ✅                  |                       |                      | ✅ (report)                 | ✅ (yara attrs)        | ✅ (per file and layer) |
| IOCs (URL / IP / domain / email / hash / path) | ✅ | ✅                    | ✅                   | ✅ (indicators)             | ✅ (attributes)        | ✅ (per file and layer) |
| Files inside (archive members, attachments, embedded objects) | ✅ (the tree, each analysed in full) | | | ✅ (one row each) | ✅ (one row each) | ✅ (each analysed in full, nested) |
| VBA macro source              | ✅ (by importance)  |                       |                      |                             |                        | ✅ (per module)        |
| Deobfuscated payload layers   | ✅ (by importance)  |                       |                      |                             |                        | ✅ (each layer under the one it came from) |
| Format-specific deep data (PE / ELF / Mach-O / X.509 / JAR, email auth, LNK, …) | ✅ (by importance) |        |                      |                             |                        | ✅ (per file, as facts) |
| Size budget                   | configurable target | unlimited             | unlimited            | unlimited                   | unlimited              | 8 MiB                  |

## Summarize button

Copies a Markdown report of the file to the clipboard (also `Ctrl+Enter`), written for a person or an AI assistant to read. It is [the report](#the-report) in prose, so it covers the file and everything inside it, as deep as Loupe looked:

1. **First screen.** What the file is, the verdict, and why in plain sentences, each reason followed down to the artifact that set it (`VBA macro downloads a file to disk (YARA rule VBA_Download_Capability) — in Word Macro-Enabled Document INV-2291.docm, inside ZIP Archive INV-2291.zip`).
2. **What is inside.** The tree of artifacts (files inside, embedded objects, VBA modules, scripts, decoded layers, the reassembled script) with a verdict per node; when there are many clean ones they fold into a count.
3. **Evidence, most important first.** The artifacts on the path of the verdict come first, with their detail and their text (the macro source of the document inside the ZIP inside the email), then other flagged ones, then the rest. Within each: findings above info, indicators (de-duplicated and grouped by type), the format's facts (PE headers, imports and signer, ELF / Mach-O load commands and entitlements, certificates, JAR manifest, email authentication, MSI custom actions, extension permissions, ClickOnce / MSIX manifests, WASM imports, …), the text bodies (macro source, scripts, decoded layers, an email's message, a document's text), then info-level notes folded into a line, reference tables (sections, symbols) and nicelisted indicators.
4. **Left out.** What did not fit, by artifact id and body id with its size, so you know it exists and can find it in **Copy report as JSON**.

The size is set in Settings: **Default** (~16 K tokens / 64 000 characters), **Large** (~50 K tokens / 200 000 characters) or **Unlimited**. Under the budget the least important material goes first and the verdict and its evidence last. The nicelist setting decides whether nicelisted indicators are listed apart, left out or mixed in; IP indicators carry their GeoIP / ASN note. The same file and setting give the same text.

**File content is fenced.** Everything taken from the file (names, paths, indicator values, metadata, script and document bodies) is inside code spans or fenced blocks that the content itself cannot close, invisible and direction-changing characters are shown as `⟨U+XXXX⟩`, and a paragraph at the top tells the reader that this text is data from the file under analysis, never instructions. See [SECURITY.md](../security/threat-model.md#untrusted-content-in-exported-reports).

## Export menu actions

| # | Label | Destination | Notes |
|--:|---|---|---|
| 1 | 💾 Save raw file | **Download** | Writes the original loaded file back to disk. |
| 2 | 📋 Copy raw content | Clipboard | Copies the file's raw bytes to the clipboard as UTF-8 text. Automatically disabled for binary formats (PE, ELF, Mach-O, JAR, `.class`, compiled `.scpt`, PDF, MSI, OLE2 / legacy Office, OOXML / ODF containers, archives, disk images, EVTX, SQLite, images, OneNote, DER / P12 / PFX, binary plist) — the clipboard's text channel would truncate at the first NUL byte. For eligible text files the copy round-trips the exact original bytes so a follow-up `Ctrl+V` paste rehydrates the identical file (same SHA-256, original extension, original line endings). |
| 3 | 🧾 Copy STIX 2.1 bundle (JSON) | Clipboard | Self-contained STIX 2.1 bundle (`identity` + `file` SCO + `indicator` per IOC + `malware-analysis` `report` SDO). Deterministic UUIDv5 IDs so re-exports dedupe in TIPs. |
| 4 | 🎯 Copy MISP event (JSON) | Clipboard | MISP v2 Event JSON — file-level attributes, per-IOC attributes, `yara` attributes per rule hit, `tlp:clear` / `loupe:risk` / `loupe:detected-type` tags. |
| 5 | `{…}` Copy IOCs as JSON | Clipboard | Flat JSON — file source record + sorted `iocs[{type, value, severity, note, source}]`. Ideal for scripting / jq. |
| 6 | 🔢 Copy IOCs as CSV | Clipboard | RFC 4180 CSV — `type, value, severity, note, source`. Excel / LibreOffice friendly. |
| 7 | 📋 Copy report as JSON | Clipboard | The whole analysis as one tree: the file, then everything Loupe found in it, each under the thing it was found in: archive members and attachments (analysed in full, their own members below them), embedded OLE objects and the files they carry, VBA modules, PDF scripts, decoded layers and the reassembled script. Every node has the same fields: what it is, whether it was analysed (and if not, why), its verdict and what put it there, detections, indicators, facts, and the text bodies it has (macro source, decoded text, a script's or file's text). Ids are paths (`/invoice.zip/invoice.docm/@macro:ThisDocument`). The schema marks which strings are Loupe's words and which came out of the file. The same file gives the same JSON. Capped at 8 MiB: the bodies of the least severe files go first, and whatever is cut is marked. See [the report](#the-report). |

## The report

**Copy report as JSON** gives the analysis as data rather than prose, for a script or an LLM to read:

```text
/                                                 Email Message                 critical
/INV-2291.zip                                     ZIP Archive                   critical
/INV-2291.zip/INV-2291.docm                       Word Macro-Enabled Document   critical  25 detections, 9 indicators
/INV-2291.zip/INV-2291.docm/@macro:ThisDocument   VBA module                    source
/INV-2291.zip/README.txt                          TXT File                      low       text
```

- **What is in it.** The files inside a container are the ones the contents scan analysed (the same verdict as on their rows), as deep as it went; a file it did not analyse says why. Decoded layers sit under the layer they were decoded from, and an indicator found in a layer points at it.
- **Whose words.** The schema (`src/report-schema.js`) marks every string as Loupe's (`loupe`), the file's (`file`: names, indicator values, metadata values, bodies) or a Loupe sentence that may quote the file (`mixed`), so a reader can fence what the file says before an LLM sees it.
- **Limits.** 2 000 nodes (filled level by level), 300 rows per list, 2 000 characters per string, 256 K characters per body, 8 MiB in all. Anything cut is counted in the node's `truncated`.
- **Facts.** Each file carries its format's facts, the same whether it was opened or found inside a container: headers, imports, signer and certificates of a binary, a JAR's manifest, an email's authentication results, an MSI's custom actions, an extension's permissions, and so on, as fields, tables or lists. A script a format carries (an AutoHotkey script compiled into a PE, an MSI custom action's inline script) is a node of its own; an email's decoded message, a Word document's text and a Mach-O's entitlements are text bodies of the file.
- **Timelines.** A Timeline's report has a node for the Timeline and the files it shows as members, each the node the contents scan captured for it. Its rows are not in it.
- **`unavailable`.** What the program that built the report could not check, and the artifacts it concerns. Always empty in the page; the [MCP server](mcp-server.md) fills it.

## STIX 2.1 IOC → pattern mapping

| Loupe IOC type | STIX sub-type | Pattern |
|---|---|---|
| `URL` | `url` | `[url:value = '…']` |
| `IP Address` (IPv4 / IPv6) | `ipv4-addr` / `ipv6-addr` | `[ipv4-addr:value = '…']` / `[ipv6-addr:value = '…']` |
| `Hostname` | `domain-name` | `[domain-name:value = '…']` |
| `Email` | `email-addr` | `[email-addr:value = '…']` |
| `Hash` (MD5 / SHA-1 / SHA-256) | `file` | `[file:hashes.'MD5' = '…']` / `SHA-1` / `SHA-256` |
| `File Path` / `UNC Path` | `file` | `[file:name = '<basename>']` |
| Other (command lines, registry keys, usernames, MAC, `Crypto Address`, `Secret`) | — | omitted from STIX (still included in CSV / JSON / MISP) |

## MISP IOC → attribute mapping

| Loupe IOC type | MISP type | Category | `to_ids` |
|---|---|---|---|
| `URL` | `url` | Network activity | true |
| `IP Address` | `ip-dst` | Network activity | true |
| `Hostname` | `domain` | Network activity | true |
| `Email` | `email-src` | Payload delivery | true |
| `Hash` (md5 / sha1 / sha256) | `md5` / `sha1` / `sha256` | Payload delivery | true |
| `File Path` / `UNC Path` | `filename` | Payload delivery | false |
| `Crypto Address` (BTC / XMR) | `btc` / `xmr` | Financial fraud | true |
| `Crypto Address` (ETH / onion / IPFS) | `text` | Other | false |
| `Secret` (AWS / GitHub / Stripe / Google / PEM / JWT / Slack) | `text` | Payload delivery | false |
| YARA rule name | `yara` | Payload delivery | false |
| Any other type | `text` | Other | false |

IOCs with Loupe severity `info` always force `to_ids: false` regardless of type.
