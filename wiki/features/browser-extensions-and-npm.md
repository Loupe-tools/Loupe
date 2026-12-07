# Browser extensions and npm packages

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

## Browser extensions

| Capability | What you get |
|---|---|
| **CRX (Chrome / Chromium / Edge)** | Parses both v2 and v3 envelopes; derives the canonical Chrome extension ID, decodes declared-vs-computed IDs and flags mismatches, surfaces RSA-SHA256 / ECDSA-SHA256 signature counts, flags malformed or empty headers. |
| **XPI (Firefox / Thunderbird)** | Plain ZIP; parses WebExtension `manifest.json` or legacy `install.rdf`. |
| **Manifest analysis (MV2 & MV3)** | Name / version / ID / author / update URL / CSP / Key; MV3 service worker vs MV2 background scripts; content scripts with matched URL patterns; permissions tiered by risk (high: `<all_urls>` and other all-sites host grants, `debugger`, the enterprise / ChromeOS device APIs; medium: `nativeMessaging`, `management`, `proxy`, `privacy`, `cookies`, `history`, `webRequest` + `webRequestBlocking`, `declarativeNetRequest`, `tabCapture`, …); `externally_connectable`, `web_accessible_resources`, `content_security_policy` (flags `unsafe-eval` / `unsafe-inline` / plain-HTTP sources in `script-src`); `chrome_url_overrides`; `update_url` off-store detection. |
| **Extension verdict** | The tier counts independent problems, not permissions. Broad reach on its own — an ad blocker or password manager with `<all_urls>`, `webRequestBlocking`, `nativeMessaging` — is medium. High needs a second, unrelated problem: an `externally_connectable` open to every site, an HTTP or throwaway-host `update_url`, a plain-HTTP script source, a broken or mismatched CRX envelope. An `externally_connectable` open to every site in an extension that holds `nativeMessaging` (any web page can reach a native binary) is critical. An unsigned XPI is listed but does not raise the tier. |
| **Extension YARA coverage** | Rules for native-messaging bridges, broad host permissions, unsafe-eval CSP, wide externally-connectable, debugger / management APIs, proxy + cookies / history combos, non-store update URLs, legacy XUL bootstrap, wide `web_accessible_resources`, in-script `eval`. |
| **Inner-file drill-down** | Manifest, scripts, icons are clickable for recursive analysis. Every file but the manifest and signature is analysed in the background with its verdict on its row, scripts and pages first. |

## npm packages

Accepts three input shapes — an `npm pack` gzip tarball (`.tgz`), a bare `package.json` manifest, or a `package-lock.json` / `npm-shrinkwrap.json`.

| Capability | What you get |
|---|---|
| **Manifest view** | Name / version / description / license / author / repository / homepage / bugs URL, declared entry points (`main`, `module`, `types`, `exports` map, `bin` targets), `engines`, publishConfig registry, `files` allowlist, workspaces. |
| **Lifecycle hook analysis** | Per-hook rows for `preinstall` / `install` / `postinstall` / `preuninstall` / `postuninstall` / `prepare` / `prepublish` / `postpublish`, each with severity. Only `preinstall` / `install` / `postinstall` run when the package is installed from the registry; a download in another hook is medium at most. Hook script bodies are scanned by YARA so malicious patterns surface as detections. |
| **Dependency walk** | `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`, `bundledDependencies` listed per group; each package name is emitted as a clickable Package Name IOC. Non-registry `resolved` URLs (git / tarball / file / HTTP) are flagged. |
| **Lockfile scan** | `package-lock.json` / `npm-shrinkwrap.json` walked for `resolved` integrity, git-commit / tarball / filesystem / plain-HTTP sources, and mismatched registry hosts; each resolved package surfaces as its own IOC row. |
| **Permission & surface signals** | Plain-HTTP repository / bugs / homepage URLs, non-official `publishConfig.registry`, shell-wrapper `bin` targets, native `binding.gyp` / `.node` artefacts, dependency-count outliers, and entry-point outliers are flagged. |
| **npm YARA coverage** | Rules for lifecycle-hook downloaders, hook `eval` / `child_process` chains, repo-exfil / bundle-stealer staging, `.npmrc` token exfil, env-var / wallet / clipboard harvesting, webhook beacons, obfuscated code, native-binary droppers, typosquat lookalike strings, bin shell-wrappers, lockfile non-registry `resolved`. |
| **Inner-file drill-down** | For `.tgz` tarballs the archive browser lists every `package/*` entry; click any file to re-analyse it (manifest → JSON viewer, JS → script analysis, etc.). Every file but `package.json` is analysed in the background with its verdict on its row, scripts first. |
