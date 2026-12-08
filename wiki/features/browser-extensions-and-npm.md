# Browser extensions and npm packages

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe shows for a browser extension (CRX, XPI) and for an npm package, what it flags, and how it rates it. Both are packages: a manifest that says what the package may do, and the files that do it.

- **The package's other files** are [files inside](cross-cutting-analysis.md#files-inside-files): each is analysed on its own, code first, with its verdict on its row. The listing works like an [archive's](archives.md).
- **A rating on this page** comes from the package's own flags. A [YARA rule](cross-cutting-analysis.md#yara-rules) or a file inside can raise the verdict above it: see [How a verdict comes about](cross-cutting-analysis.md#how-a-verdict-comes-about).

## Browser extensions

| Package | What Loupe reads |
|---|---|
| CRX (Chrome, Chromium, Edge), versions 2 and 3 | The header with its keys and signatures, then the manifest in the ZIP behind it |
| XPI (Firefox, Thunderbird) | `manifest.json`, or the `install.rdf` of a legacy add-on, and whether Mozilla's signature files are there |

### What an extension's view shows

- **A summary**: name, version, manifest version (MV2 or MV3), author, update URL, whether it is signed, and the flags below.
- **Chrome Extension ID**, worked out from the package's public key. A version 3 CRX also shows the ID its header declares, whether the two match, and how many RSA and ECDSA signatures it has.
- **Declared Permissions**, sorted by risk: high (the reach flagged below), medium (the likes of `nativeMessaging`, `proxy`, `cookies`, `history` and `webRequest`) and low.
- **Entry Points / Extension Surface**: the service worker (MV3) or background scripts (MV2), content scripts with the sites they run on, the content security policy (CSP), `web_accessible_resources` (files a web page may load) and `externally_connectable` (who may send the extension messages).
- **Package Contents**: every file, opened with a click.

Loupe does not verify a package's signature.

### What is flagged in an extension

| Kind of problem | What is flagged | Severity |
|---|---|---|
| Reach | Host access to every site, a content script on every page, `debugger`, an enterprise or ChromeOS device permission | `high` |
| Exposure | `externally_connectable` open to every site, or to every extension | `high` |
| Exposure | `externally_connectable` open to every site, in an extension that holds `nativeMessaging`: any web page can reach a native program | `critical` |
| Exposure | `web_accessible_resources` open to every site | `medium` |
| Code | A CSP that lets script load over plain HTTP | `high` |
| Code | A CSP that allows `unsafe-eval` or `unsafe-inline` script | `medium` |
| Updates | `update_url` over plain HTTP, or on a low-reputation host such as a tunnel or dynamic DNS | `high` |
| Updates | `update_url` outside the browser stores | `medium` |
| Package | A version 3 CRX header that is malformed, empty or unsigned, or declares an ID that matches none of its keys | `high` |
| Legacy | A legacy Firefox add-on (`install.rdf`) | `medium` |

### How an extension is rated

The rating counts kinds of problem, not flags or permissions.

- **One kind of `high` problem is `medium`.** Broad reach alone is what an ad blocker or a password manager has: `<all_urls>`, `webRequestBlocking`, `nativeMessaging`.
- **Two kinds are `high`**: broad reach and an update URL over plain HTTP, say. Two kinds of `medium` problem are `medium`.
- **The `critical` flag is `critical`** by itself.
- **An unsigned XPI is [listed](glossary.md).** It does not change the rating.
- **A manifest Loupe cannot read** (damaged, or past 16 MiB) is said at `medium`, and the extension's files are still analysed.
- **YARA rules for extensions** read the manifest, for much of what the table flags and for the `nativeMessaging`, `management`, `proxy`, cookie and history permissions. Most are `medium`; the rule for an `externally_connectable` open to every site is `high`.

## npm packages

Loupe reads three kinds of file: a package tarball as `npm pack` writes it (`.tgz`), a bare `package.json`, and a lockfile (`package-lock.json` or `npm-shrinkwrap.json`).

### What a package's view shows

- **A summary**: name, version, license, author, repository, homepage, bug tracker and publish registry.
- **Install-time Execution**: each lifecycle hook with its command and severity.
- **Entry Points**: `main`, `module`, `types`, the `exports` map and the `bin` targets.
- **Dependencies** by group: runtime, dev, peer, optional and bundled. A lockfile lists the packages it locks.
- **Risk Indicators**: the flags below.
- **Files**, in a tarball: every file, opened with a click and analysed as a file inside it; the manifest is read as the package's own, and the File Count says so.
- **Indicators**, in the sidebar: each dependency as a **Package Name**, up to a fixed number, and each `resolved` URL of a lockfile.

### What is flagged in a package

| Where | What is flagged | Severity |
|---|---|---|
| An install hook: `preinstall`, `install`, `postinstall` | It downloads with `curl` or `wget`, evaluates or decodes code, or starts a shell or a child process | `critical` |
| An install hook | It reaches the network, installs something or writes files | `high` |
| An install hook | Any other command but a bare `echo` or `exit 0` | `medium` |
| Another hook, such as `prepare` or `prepack` | What would be `critical` or `high` in an install hook | `medium` |
| Dependencies | A name on Loupe's list of lookalikes of popular packages (typosquats) | `high` |
| Lockfile | A package fetched (`resolved`) from outside the official registries | `medium` |
| Manifest | A repository URL over plain HTTP, or a `publishConfig.registry` outside the official registries | `medium` |
| Manifest | A `bin` target that is a shell or Python script | `medium` |
| Tarball | Pre-built native code, such as `.node`, `.so`, `.exe` or `.wasm` | `medium` |
| Tarball | Files that look like secrets (`.env`, `.npmrc`, `.git`, SSH keys), in a package with no `files` list | `high` |

Only the install hooks run when someone installs the package from the registry. The others run when it is packed or published, or on an install from git.

### How a package is rated

- **Loupe adds the flags up.** Alone, a `critical` flag rates the package `high`, a `high` flag `medium` and a `medium` flag `low`. Each further flag adds to that.
- **YARA rules for npm** read the manifest and, in a tarball, the script files its `scripts` commands name.
- They cover hooks that download or `eval`, theft of `.npmrc` tokens, environment variables and wallets, clipboard address swapping, webhook beacons, obfuscated code, native-binary droppers, typosquat names and lockfile sources off the registry.
