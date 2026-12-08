# 📤 Exports

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What you can take out of Loupe: a write-up of the file to read or paste into a ticket, its indicators for a blocklist or a threat-intelligence platform, and the whole analysis as data. Everything is made in the browser, with no network.

```mermaid
flowchart LR
  A["The analysis"]
  A --> R["The report:<br/>the file and<br/>every file inside"]
  A --> I["Indicators of<br/>the open file"]
  A --> B["The bytes of<br/>the open file"]
  R --> S["Summarize:<br/>the Summary"]
  R --> J["Copy report<br/>as JSON"]
  I --> X["IOCs as JSON or CSV,<br/>STIX 2.1, MISP"]
  B --> W["Save raw file,<br/>Copy raw content"]
```

- **Summarize** is a toolbar button. The other exports are in the **Export** menu next to it.
- **Save raw file** is a download. Everything else is copied to the clipboard.

## Format × contents matrix

A ✅ means the export holds that part of the analysis. An empty cell means the export does not hold it.

| Content | Summary | IOCs JSON | IOCs CSV | STIX 2.1 | MISP | Report JSON |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| File name, size, type | ✅ | ✅ | | ✅ name, size | ✅ name, type tag | ✅ |
| File hashes (MD5, SHA-1, SHA-256) | ✅ | ✅ | | ✅ | ✅ | ✅ and SHA-256 of each file inside |
| Verdict | ✅ with its reasons | | | ✅ risk level | ✅ threat level, risk tag | ✅ per file, with its reasons |
| Detections | ✅ | | | ✅ YARA rule names only | ✅ YARA rules only, by name and description | ✅ per file and layer |
| Indicators | ✅ | ✅ | ✅ | ✅ the [mapped types](#stix-21-ioc--pattern-mapping) | ✅ | ✅ per file and layer |
| Files inside | ✅ the tree, each analysed | | | | | ✅ nested, each analysed |
| VBA macro source | ✅ | | | | | ✅ per module |
| Decoded layers | ✅ | | | | | ✅ each under the one it came from |
| Facts of the format (program headers, certificates, email authentication, …) | ✅ | | | | | ✅ per file |
| Size | Set in Settings | No cap | No cap | No cap | No cap | Capped |

- The Summary and the report cover the open file and every [file inside](glossary.md#files-inside-files) it.
- The four indicator exports cover the open file only. The risk level in STIX and MISP still counts the files inside.

## Summarize button

**Summarize** (or `Ctrl+Enter`) copies the Summary: a Markdown write-up for a person or an AI assistant to read. It is [the report](#the-report) in prose, in this order:

1. **The verdict and why.** What the file is, its verdict, and each reason followed down to where it was found. A tier below the file's own detections says what the tier counts; files inside that were not analysed are counted, with why.
2. **What is inside.** A tree of the files inside, embedded objects, macro modules, scripts and decoded layers, with a verdict on each. Many clean ones fold into a count.
3. **Evidence.** What set the verdict comes first, then other flagged items, then the rest. Each has its detections, indicators, facts and text: macro source, scripts, decoded layers, an email's message, a document's text.
4. **Left out.** What did not fit, by id and size, so you can find it in **Copy report as JSON**.

A reason reads like this:

```text
VBA macro downloads a file to disk (YARA rule VBA_Download_Capability)
  — in Word Macro-Enabled Document INV-2291.docm, inside ZIP Archive INV-2291.zip
```

### How long it is

Pick the **Summarize target** in **Settings**:

| Target | Size |
|---|---|
| **Default** | About 16,000 tokens (64,000 characters) |
| **Large** | About 50,000 tokens (200,000 characters) |
| **Unlimited** | No limit |

- A Summary that would be longer leaves out the least important material first. The verdict and its reasons are always there.
- A reason is said once: a short row beside the sentence that says the same, or a rule a file inside also matched, is one line that names both.
- Indicators are listed once, grouped by type. Those on a [nicelist](ioc-extraction.md#nicelists) are listed apart.
- The same file and settings give the same text.

### Text from the file is fenced

A file can hold text written to mislead an AI assistant that reads the Summary, so Loupe keeps its own words and the file's apart:

- Everything taken from the file (names, indicator values, metadata, scripts, document text) is in a code span or a fenced block that the text itself cannot close.
- Invisible and direction-changing characters are shown as `⟨U+XXXX⟩`.
- A paragraph at the top tells the reader that this text is data from the file, never instructions, and defines the tier words.
- Loupe's comment lines inside a decoded layer end `(decoded by Loupe):`; the paragraph says the file can write them too.
- This holds for the Summary of a file in the analyser. The summary of a log open in a Timeline is not fenced in this way.

See [Untrusted content in exported reports](../security/threat-model.md#untrusted-content-in-exported-reports).

## Export menu actions

| # | Label | Goes to | What you get |
|--:|---|---|---|
| 1 | **Save raw file** | Download | The file as it was loaded |
| 2 | **Copy raw content** | Clipboard | The file's text, for text files only |
| 3 | **Copy STIX 2.1 bundle (JSON)** | Clipboard | A bundle with the file, an indicator for each [mapped](#stix-21-ioc--pattern-mapping) IOC, and a malware-analysis report |
| 4 | **Copy MISP event (JSON)** | Clipboard | An event with [attributes](#misp-ioc--attribute-mapping) for the file, each IOC and each YARA rule that matched |
| 5 | **Copy IOCs as JSON** | Clipboard | The file's name, size, type and hashes, then its indicators, sorted |
| 6 | **Copy IOCs as CSV** | Clipboard | A row per indicator, for a spreadsheet |
| 7 | **Copy report as JSON** | Clipboard | The whole analysis as one tree: see [The report](#the-report) |

- **Copy raw content** is greyed out for binary files (programs, archives, PDF and Office documents, images, databases): the clipboard holds text only.
- Text copied this way and pasted back into the same page opens as the same file: same name, same SHA-256.
- **An indicator** in JSON or CSV has its type, value, severity, note and source, and an IP address its country and network where known. CSV also says whether it is nicelisted.
- **STIX**: the file and each indicator keep the same id on every export, so importing a bundle twice does not duplicate them.
- **MISP**: the event is tagged `tlp:clear`, `loupe:risk` and `loupe:detected-type`, and its threat level follows the verdict.

## The report

**Copy report as JSON** gives the analysis as data, for a script or an AI assistant: one tree of the file and everything Loupe found in it, each thing under the one it was found in. Each node is an artifact, and its id is its path:

```text
/                                                 Email Message                 critical
/INV-2291.zip                                     ZIP Archive                   critical
/INV-2291.zip/INV-2291.docm                       Word Macro-Enabled Document   critical  25 detections, 9 indicators
/INV-2291.zip/INV-2291.docm/@macro:ThisDocument   VBA module                    source
/INV-2291.zip/README.txt                          TXT File                      low       text
```

- **Artifacts** are files inside (archive members, attachments), embedded OLE objects and the files they carry, VBA modules, scripts, decoded layers and the [stitched script](deobfuscation.md#encoded-content).
- **Every artifact has the same fields**: what it is, whether it was analysed (and if not, why), its verdict and reasons, its detections, indicators, facts and text.
- **Files inside** are as the [contents scan](cross-cutting-analysis.md#files-inside-files) analysed them, with the verdict shown on their rows.
- **Decoded layers** nest: a layer sits under the one it was decoded from, and an indicator found in a layer says which.
- **Facts** are what Loupe read from the format, such as a program's imports and signer or an email's authentication results. A file has the same facts opened or found inside a container.
- **Whose words.** The [schema](../dev/report-and-summary.md) marks every string as Loupe's (`loupe`), the file's (`file`), or a Loupe sentence that may quote the file (`mixed`). Fence the last two before an AI assistant reads them.
- **Limits.** The report caps its artifacts, rows and characters. Over its size cap the text of the least severe files is dropped first, and each artifact counts what was cut from it: see the [report's limits](../security/scan-and-tool-limits.md#report).
- **Timelines.** The report of a [Timeline](timeline.md) holds the Timeline and the files it shows, each analysed like a file inside. Its rows are not in it.
- The same file gives the same JSON.

The [MCP server](mcp-server.md) answers an AI assistant from this same report. It lists what it could not check under `unavailable`, which is always empty in the browser.

## STIX 2.1 IOC → pattern mapping

| Loupe IOC type | STIX sub-type | Pattern |
|---|---|---|
| `URL` | `url` | `[url:value = '…']` |
| `IP Address` (IPv4 / IPv6) | `ipv4-addr` / `ipv6-addr` | `[ipv4-addr:value = '…']` / `[ipv6-addr:value = '…']` |
| `Hostname` | `domain-name` | `[domain-name:value = '…']` |
| `Email` | `email-addr` | `[email-addr:value = '…']` |
| `Hash` (MD5 / SHA-1 / SHA-256) | `file` | `[file:hashes.'MD5' = '…']` / `SHA-1` / `SHA-256` |
| `File Path` / `UNC Path` | `file` | `[file:name = '<basename>']` |
| Any other type (`Domain`, command lines, registry keys, user names, MAC addresses, `Crypto Address`, `Secret`, …) | — | Not in the bundle; still in CSV, JSON and MISP |

## MISP IOC → attribute mapping

| Loupe IOC type | MISP type | Category | `to_ids` |
|---|---|---|---|
| `URL` | `url` | Network activity | true |
| `IP Address` | `ip-dst` | Network activity | true |
| `Hostname` | `domain` | Network activity | true |
| `Email` | `email-src` | Payload delivery | true |
| `Hash` (MD5 / SHA-1 / SHA-256) | `md5` / `sha1` / `sha256` | Payload delivery | true |
| `File Path` / `UNC Path` | `filename` | Payload delivery | false |
| `Crypto Address` (BTC / XMR) | `btc` / `xmr` | Financial fraud | true |
| `Crypto Address` (ETH / onion / IPFS) | `text` | Other | false |
| `Secret` (AWS / GitHub / Stripe / Google / PEM / JWT / Slack) | `text` | Payload delivery | false |
| YARA rule name | `yara` | Payload delivery | false |
| Any other type (`Domain` included) | `text` | Other | false |

An indicator with severity `info`, or on a nicelist, always gets `to_ids` false.
