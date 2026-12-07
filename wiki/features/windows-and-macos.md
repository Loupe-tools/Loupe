# Windows and macOS formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

## Windows

| Capability | What you get |
|---|---|
| **LNK inspection** | MS-SHLLINK binary parser — target path, arguments, hotkey, shell-item chain, full ExtraData blocks, timestamps, dangerous-command detection, UNC credential-theft patterns, TrackerDataBlock machine-ID + MAC. Every path/argument surfaces as its own sidebar IOC. |
| **HTA analysis** | Script extraction, `<HTA:APPLICATION>` attribute parsing, obfuscation detection, 40+ suspicious-pattern checks, stealth-window combination detection (YARA). |
| **MSI analysis** | Custom actions, embedded files, Authenticode verdict, and clickable streams. Each custom action is rated for what it runs, read from the database (WiX QuietExec actions by the command line their property holds): a command line that downloads and runs, or encoded PowerShell, is critical; inline PowerShell, mshta, certutil and the like, or a program started from a temp folder, high; a script custom action, a script or DLL through its host, or a custom-action DLL that does not call Windows Installer, medium. Being an installer (a CustomAction or Binary table, services, registry writes, no signature) is shown, not rated. The files the package carries (Binary table entries such as custom-action DLLs and scripts, icons) are analysed in the background, with their verdicts on their rows; an embedded cabinet, the program being installed, is listed as not analysed. Very large installers open as a summary first. |
| **ClickOnce** | Parses `.application` / `.manifest` — assembly identity, deployment codebase, entry point, trust info, signature subject + thumbprint, dependent assemblies. Flags AppDomainManager hijacking, plain-HTTP deployment, FullTrust requests, tunnelling / dynamic-DNS / raw-IP codebases, and disposable-infrastructure dependencies. The tier counts independent problems: FullTrust (what most ClickOnce apps request) or a missing signature alone stays low, an HTTP codebase is medium, and a full-trust app with an AppDomainManager override delivered over HTTP or from a throwaway host is critical. |
| **MSIX / APPX / App Installer** | Parses `.msix` / `.msixbundle` / `.appx` / `.appxbundle` packages and standalone `.appinstaller` XML — identity, capabilities (tiered), applications, entry points, and extensions (full-trust process, startup task, app-execution alias, protocol, COM, background tasks). Verifies the package signer against the manifest's Publisher — a mismatch means the package was re-signed / repackaged. Flags silent auto-updates and suspicious update URIs. The tier counts independent problems: a signed full-trust desktop package (`runFullTrust`, `Windows.FullTrustApplication`) is ordinary and stays low; high needs two unrelated problems, such as a hijacked command alias plus an elevation capability, or a plain-HTTP package source on a throwaway host. Inner files are clickable for recursive analysis. |

## macOS scripts, property lists & installers

| Capability | What you get |
|---|---|
| **AppleScript / JXA** | Source files (`.applescript`, `.jxa`) with syntax highlighting; compiled `.scpt` binaries mined for strings and embedded source. Flags `do shell script`, `display dialog`, `with administrator privileges`, and similar patterns. |
| **Property lists** | Parses both XML and binary plist into an interactive tree view — expandable nested structures, LaunchAgent / LaunchDaemon detection, persistence keys, suspicious URL schemes, privacy-sensitive entitlements. |
| **DMG (Apple Disk Image)** | Enumerates partitions, detects encrypted envelopes, and extracts embedded `.app` bundle paths even when full filesystem walking isn't possible. |
| **PKG (flat installer)** | Parses xar TOC + `Distribution` / `PackageInfo` XML; clickable entry drill-down (zlib-encoded members are inflated); flags dangerous install-time script names (`preinstall`, `postinstall`, `preflight`, `postflight`, `InstallationCheck`, `VolumeCheck`). Every member is analysed in the background with its verdict on its row, except a component's `Payload` (the program being installed), which is listed as not analysed; bzip2-encoded members say "not analysed" too. |
| **ZIP-wrapped `.app` bundles** | The ZIP listing also surfaces embedded macOS `.app` bundles — each bundle root is emitted as its own IOC, and hidden bundles (leading-dot dirs), unsigned bundles (no `_CodeSignature/`), and multi-bundle ZIPs are flagged high-severity. |
| **macOS installer detection** | YARA rules for xar / UDIF magic, encrypted-envelope heuristics, `.app` bundle launchers, hidden bundles. Dangerous install-time scripts (`preinstall`, `postinstall`, etc.) are flagged. |
