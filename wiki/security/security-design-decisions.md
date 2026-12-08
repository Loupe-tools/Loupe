# Security Design Decisions

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

The choices that shape Loupe's security, each with its reason. What they add up to is on [Threat model](threat-model.md).

## What ships

| Decision | Why |
|---|---|
| Plain JavaScript, and no package manager for what ships | No chain of transitive dependencies to trust |
| Third-party libraries are committed under `vendor/` and pinned by SHA-256 in [`VENDORED.md`](../../VENDORED.md) | An upgrade shows in review as a changed hash, and a build gate fails on a file that does not match its hash |
| The build is reproducible | The same commit gives the same bytes, so anyone can [rebuild a release and compare](../../SECURITY.md#reproducible-build) |
| The release workflow builds each release and signs it with [Sigstore](https://www.sigstore.dev/) keyless signing | The signature ties each file to the release workflow, with no long-lived key to steal ([Verify Your Download](../../SECURITY.md#verify-your-download)) |
| Each release has a signed list of its components, `loupe.cdx.json` (a CycloneDX 1.5 SBOM), generated from `VENDORED.md` | Supply-chain tools can read what ships: each vendored library with its version, licence, SHA-256 and upstream |
| OpenSSF Scorecard runs weekly and on each push to `main` | An automated score of pinned dependencies, branch protection, token permissions, signed releases and static analysis |

## The page

| Decision | Why |
|---|---|
| The CSP is a `<meta>` tag in the file | The policy travels with the file, so it applies on `file://`, where no server sends a header ([Full Content-Security-Policy](content-security-policy.md)) |
| One inline script in `<head>` applies the saved theme before first paint | It needs no exception in the CSP: its text is fixed at build time, and `script-src` allows it by its hash, like every other script |
| A sandbox preview grants one permission, `allow-same-origin` | The page has to reach into the frame to scroll it. Scripts stay off ([How a preview is sandboxed](threat-model.md#how-a-preview-is-sandboxed)) |
| Limits are named constants, most of them in `PARSER_LIMITS` | Each limit can be found, audited and tightened by name ([Parser limits](parser-limits.md)) |
| A link in the body of an email is not clickable, and shows its address in a tooltip | You can inspect a hostile URL without opening it by accident |

## Regular expressions

| Decision | Why |
|---|---|
| Every regular expression Loupe runs over a file's text, those of its own YARA rules included, must take near-linear time | Nothing can interrupt one regex call, so no time limit bounds a slow one. A test attacks each with long runs ([Regular expressions on file text](../dev/footguns-and-tripwires.md#regular-expressions-on-file-text)) |
| A regular expression you type goes through `safeRegex` (`src/constants.js`) before it runs | It runs over text an attacker wrote, and a slow one would freeze the page |

What you type, and what is checked:

- `safeRegex` screens the Timeline's query language and **Extract values**, the scratchpad's **Find and replace** and **Extract**, and the MCP server's `loupe_search`.
- It refuses a pattern over 2,048 characters, and one with the same repeated group twice in a row.
- The Timeline refuses a pattern over 1,024 characters.
- `safeRegex` marks a repeat inside a repeated group, such as `(a+)+`, as possibly slow. The scratchpad refuses such a pattern; the Timeline and `loupe_search` still run it.
- **Extract values** first tries a pattern on up to 1,000 rows, and refuses one that takes over 250 ms.
- A regex in a YARA rule you upload does not go through `safeRegex`. Only its length is checked: 2,048 characters at most. [Time](parser-limits.md#time) says what stops a slow scan.

## Exports

| Decision | Why |
|---|---|
| Text from the file is fenced in the Summary | A language model usually reads the Summary, and the file's text must reach it as data, not as instructions ([Untrusted content in exported reports](threat-model.md#untrusted-content-in-exported-reports)) |
| In a Timeline's CSV exports, a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'` | A field of a log cannot run as a formula when the export is opened in a spreadsheet |

- Only the Timeline's CSV exports do this.
- **Copy as CSV** and **Download CSV** on an event log or a SQLite database opened in the analyser, and **Copy IOCs as CSV**, write each cell as the file gives it.
