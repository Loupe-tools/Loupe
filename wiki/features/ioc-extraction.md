# IOC extraction

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

An [indicator](glossary.md) (IOC) is a value worth blocking or searching for: a URL, a domain, an IP address, a file path. Loupe pulls them out of every file, uncovers the ones a file disguises, and lists them in the sidebar under **Indicators**.

```mermaid
flowchart LR
  T["Text, macros<br/>and strings"] --> I["Indicators"]
  D["Decoded layers"] --> I
  M["Metadata"] --> I
  Q["QR codes"] --> I
  I --> S["Sidebar<br/>filter, jump, copy"]
  I --> E["Exports<br/>CSV, JSON, STIX, MISP"]
```

## Where indicators come from

- **The file's text**: a document's content, the source of its macros, the strings of a program.
- **[Decoded layers](deobfuscation.md)**: what Base64, compression or XOR was hiding.
- **Strings a script builds**: [Script deobfuscation](deobfuscation.md#script-deobfuscation) covers PowerShell, cmd.exe, VBScript, VBA and JScript.
- **The format's own fields**: see [Indicators from metadata](#indicators-from-metadata).
- **[QR codes](scripts-java-web-images.md#qr-codes)** in images and PDF pages.

## Kinds found in text

| Kind | What is found | Severity |
|---|---|---|
| URL | `http` and `https` addresses | `info` |
| Email | Email addresses | `info` |
| IP Address | IPv4 and IPv6, with or without a port | `info`; `medium` with a port |
| File Path | Windows paths, and Unix or macOS paths under system folders such as `/etc`, `/tmp` and `/Library` | `medium` for Windows, `info` for the rest |
| UNC Path | Network paths such as `\\server\share\file` | `medium` |
| Registry Key | Keys under `HKLM`, `HKCU` and the other root keys | `medium` |
| Crypto Address | Bitcoin, Ethereum and other EVM chains, Monero, Tor v3 onion hosts, IPFS content IDs | `medium` |
| Secret | AWS access key IDs, GitHub and Slack tokens, live Stripe keys, Google API keys, the header of a PEM private key, JSON Web Tokens (JWT) | `high`; `medium` for a JWT |

- Private, loopback and other reserved IP ranges are skipped, and so are numbers that are a version, not an address: three zero octets (`1.0.0.0`), a `v` on the number (`v1.2.3.4`), or after the word `version` (`FileVersion = 1.2.3.4`). A flag such as `nc -v 1.2.3.4` is an address.
- A number right after a browser's, a browser engine's or an office suite's name, as a User-Agent or a document's generator writes it (`Chrome/4.0.249.0`, `LibreOffice/6.0.7.3`), is a version. After any other word (`DIRECT/198.51.100.23` in a proxy log) it stays an address.
- A UNC path adds its server as a hostname or an IP address, its long form (`\\?\UNC\host`) and IPv6 names (`fe80--1.ipv6-literal.net`) included. A server written as one number, or a NetBIOS name with `_`, is left as it is.
- An address with an octet written with leading zeros (`192.168.001.010`) is listed as written, as a hostname: resolvers read such octets differently.
- A host that `curl` or `wget` fetches without a scheme (`curl -o x.hta dl.example.com/a`) is a URL, or a domain without a path. Only where every word before it is one of the tool's options, an option's value or another host: not prose ("curl up with…").
- A string escape left on a URL's end (`…\n`) is cut off.
- URLs and paths in a string an analyser put back together (an AppleScript command built from character codes, an MSI custom action's command line) are indicators, noted with where they came from.
- A domain Loupe took only from nicelisted URLs is nicelisted with them.
- A URL or an IP address found in a decoded layer is `high`, and its row names the layers it was decoded from.
- A severity ranks the row. An indicator in the file's text does not raise the [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about) by itself: a YARA rule, a decoded layer or the format's analyser does.
- Loupe keeps a limited number of each kind, so thousands of URLs cannot crowd out the rest. The Summary and the report say how many were left out.

## Disguised indicators

| In the file | What Loupe lists |
|---|---|
| A defanged value: `hxxp://`, `1[.]2[.]3[.]4`, `user[@]example[.]com` | The real URL, IP address or email address, at `medium`, noted `Refanged` |
| A URL with `\u0061` or `\x61` escapes, or percent-encoded letters in its host or path | The URL as written, and the decoded URL at `medium` |
| A host written as one number, in hex or in octal: `http://3232235521/` | The decoded URL and its IP address, both at `medium` |
| A URL carried in another URL's query, as redirectors do | The inner URL at `medium`, noted `Nested URL (query param)` |
| A link wrapped by Microsoft SafeLinks or Proofpoint URLDefense | The wrapper, and the URL it wraps at `high` |

A click on a refanged row goes to the defanged text in the file. A refanged value is typed by its shape: four numbers are an IP address, a name with no path a domain.

## What Loupe adds

- **The registrable domain.** Every URL with a host name gets a **Domain** row: `example.co.uk` for `https://a.b.example.co.uk/x`. It comes from the public-suffix list, so you can search by domain without retyping the URL.
- **The IP address of a URL** whose host is an address, as a row of its own at `medium`.
- **The country** of each public IPv4 address, from a database built into Loupe. Nothing is looked up online.
- **Region, city and network owner (ASN)**, once you load your own MaxMind-format databases under **Settings** › **🌍 GeoIP database**.

## Suspicious hosts and hidden characters

These are rows under **Detections**, each at `medium`:

| In the file | The row says |
|---|---|
| A URL whose host is punycode (`xn--…`) | `Punycode/IDN host`: it may be a lookalike of another domain |
| A host on a dynamic-DNS or tunnelling service such as DuckDNS, ngrok or trycloudflare, in a script, a document or a decoded layer | The YARA rule that matched |
| A text-direction control character, the "Trojan Source" trick (CVE-2021-42574) | The character's code point |
| A zero-width character inside a word | The character's code point, and the word |
| A word that mixes Latin, Cyrillic or Greek letters | The word, and the alphabets it mixes |

- In a script or a document, a dynamic-DNS or punycode host raises the verdict to `medium`: a YARA rule matches it.
- The three hidden-character rows do not raise the verdict by themselves.

## Indicators from metadata

A format's analyser adds the values an investigator searches other files for:

| Kind | Where it comes from |
|---|---|
| GUID | A shortcut's file ID and the MSI product code it names; the XMP document and instance IDs of a PDF or an image; a Mach-O's UUID |
| Username | The author of a PDF or an MSI; the artist, owner or by-line of an image |
| Hostname, MAC Address | The machine a shortcut was made on |
| Command Line | A shortcut's arguments; an MSI's custom actions; the program a PDF launch action runs |
| Hash | The SHA-256 of a program's overlay; a camera's serial number |

- An image's GPS position is a `medium` row under **Detections**, and rates the image `medium`.
- The file's own MD5, SHA-1 and SHA-256 are under **File info**: see [Cross-cutting](cross-cutting-analysis.md#also-for-every-file).
- Other formats add their own, such as the sender and the recipients of an [email](email.md).

## Using the list

- **Filter.** Type in **Filter findings…**, or click a severity or a kind above the table.
- **Jump.** Click a row to highlight the value in the file's view. Click again for its next occurrence.
- **Copy.** **📋** on a row copies its value.
- **Export.** The **Export** menu has **Copy IOCs as CSV**, **Copy IOCs as JSON**, **Copy STIX 2.1 bundle (JSON)** and **Copy MISP event (JSON)**: see [Exports](exports.md#export-menu-actions).
- The [Summary](exports.md#summarize-button) lists the indicators too, with the country of each IP address.

## Nicelists

A nicelist names hosts and addresses you know to be harmless, so they stop crowding the list.

- A URL, domain, hostname or email address on a nicelist is dimmed and sorted to the bottom. **🙈 Hide** removes those rows; **👁 Show** brings them back.
- A nicelist never hides or changes a row under **Detections**.
- **Default Nicelist** ships with Loupe: cloud providers, package registries, certificate authorities, XML schema addresses. You can switch it off.
- **Your own lists** (your organisation's domains, your users' addresses) are under **Settings** › **Nicelists** (`N`): **＋ New list**, **⬆ Import…** from a CSV, JSON or text file, and **⬇ Export all**.
