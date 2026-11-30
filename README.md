<h1><img src="screenshots/logo.svg" width="36" height="36" alt="" align="top"> Loupe</h1>

**Inspect suspicious files in your browser. Fully offline, one HTML file.**

Nothing is uploaded. Nothing is installed. Drop a file and look inside.

**[▶ Try it at loupe.tools](https://loupe.tools/)** · [⬇️ Download `loupe.html`](https://github.com/Loupe-tools/Loupe/releases/latest/download/loupe.html) · [Features](FEATURES.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

![License: MPL-2.0](https://img.shields.io/badge/License-MPL%202.0-brightgreen.svg)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12604/badge)](https://www.bestpractices.dev/projects/12604)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Loupe-tools/Loupe/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Loupe-tools/Loupe)

<p align="center">
<img src="screenshots/hero.png" alt="Loupe analysing a file" width="800">
</p>

## What it does

- **Opens 120+ file types**: email, Office, PDF, archives, scripts, Windows / Linux / macOS binaries, certificates, images, and more. Renamed files are detected by content.
- **Finds what matters**: URLs, IPs, hashes, and other indicators; nearly 600 built-in YARA rules; macro and phishing checks.
- **Peels obfuscation**: nested Base64, hex, gzip, XOR, and PowerShell / JavaScript / Bash tricks, layer by layer.
- **Builds timelines**: EVTX, CSV, logs, packet captures, and browser history in one fast, filterable view, up to a million rows.
- **Exports** to STIX 2.1, MISP, CSV, or a summary you can paste anywhere.

It never runs the file. Use it to triage, then escalate to a sandbox if needed.

## Get started

1. Open [loupe.tools](https://loupe.tools/), or download `loupe.html` and double-click it.
2. Drop a file or folder, click **Open**, or paste with **Ctrl+V**.
3. Press **?** for shortcuts.

Files you open stay in the **Workspace** menu so you can switch between them. Drop several at once and pick the ones you want from the list. Drop logs on **Add to this Timeline** to merge them into the Timeline you're looking at.

Sample files for every format are in [`examples/`](examples/).

## Why trust it

- **No network.** A strict [Content-Security-Policy](SECURITY.md#full-content-security-policy) blocks every request.
- **Signed and reproducible.** Releases are Sigstore-signed with build provenance and an SBOM. [How to verify](SECURITY.md#verify-your-download).
- **Readable.** Plain JavaScript, no framework. The shipped file is the source without comments.

## Screenshots

<p align="center">
<img src="screenshots/analysis.png" alt="File analysis with the security sidebar" width="400">
<img src="screenshots/yara.png" alt="YARA rule editor" width="400">
<img src="screenshots/timeline.png" alt="Timeline view" width="808">
</p>

## Contributing

Bug reports, format requests, YARA rules, and parsers are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MPL-2.0](LICENSE).
