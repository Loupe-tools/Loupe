# Windows and macOS formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The Windows and macOS files that are neither programs nor documents: shortcuts, HTML Applications, settings files, AppleScript, property lists, disk images and macOS installers. For each one: what Loupe shows, what it flags and how it rates it.

- Programs are on [Native binaries](native-binaries.md), scripts on [Scripts, Java, web & images](scripts-java-web-images.md), archives on [Archive drill-down](archives.md).
- A rating below is what the format's analyser and its [YARA rules](cross-cutting-analysis.md#yara-rules) give. A decoded payload or a file inside can raise the [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about) further.
- The YARA rules for suspicious commands scan the text formats on this page too.

## Windows

MSI, ClickOnce, MSIX, APPX and App Installer files are on [Windows installers and packages](windows-installers.md).

### Shortcuts (LNK)

- **What it runs**: target, arguments, working folder, icon and hotkey, and the whole command line under **Reconstructed Command**.
- **Where it was made**: timestamps, and the name and MAC address of the computer that created it.
- **The rest of the file**: the shell item chain and the extra data blocks.
- Every path, the arguments, the computer name and the MAC address are [indicators](glossary.md) of their own.
- The environment-variable paths of the extra data blocks (`%SystemRoot%\…`) are facts, as the shortcut wrote them.

| What is found | Rating |
|---|---|
| PowerShell, `cmd`, `mshta`, a script host, `certutil`, `rundll32` or a similar program in the command | `high` or `critical` |
| A target that is a script file, such as `.js`, `.vbs`, `.hta` or `.ps1` | `critical` |
| An encoded command, an execution-policy bypass, a download call | `high` |
| A document's icon on a target that is a program or a script | `high` |
| An icon loaded from a network share or a URL | `high` |
| A double extension such as `.pdf.lnk`, or a path through `%TEMP%` or `%APPDATA%` | `high` |
| A network share path, a window set to hidden, hidden or system attributes | `medium` |
| A hotkey | `low` |

### HTML Applications (HTA)

An HTA is a web page that Windows runs as a program, with full access to the system. Loupe shows its `<HTA:APPLICATION>` attributes, each script block with its language, and the full source.

| What is found | Rating |
|---|---|
| A script that starts PowerShell or runs a command through `WScript.Shell` | `critical` |
| A download through an HTTP object, `URLDownloadToFile` or `ADODB.Stream` | `critical` |
| Two or more attributes that hide its window | `high` |
| Nothing else: the file is an HTA | `medium` |

### Settings, setup and link files

Each opens as its parsed entries (keys, sections, script blocks, locations) above the source. Each is `medium` for what it is, and higher for what it holds:

| File | `high` | `critical` |
|---|---|---|
| `.reg` registry file | A services key, a Windows Update policy | A Run key, an Image File Execution Options debugger, Defender switched off |
| `.inf` setup file | A reference to `rundll32`, `regsvr32` or a script host | Commands run before or after setup, a CMSTP reference |
| `.sct` scriptlet | A script block | A `regsvr32` reference |
| `.scf` Explorer command | An icon or command on a network share | |
| `.library-ms`, `.searchConnector-ms` | A location on a network share | |
| `.mof` WMI schema | A script consumer, a filter binding | A command-line consumer |

- Three or more `high` findings in a `.reg` or `.inf` file make it `critical`.
- In a `.mof`, a consumer is the script or command that WMI runs when an event fires.

An internet shortcut (`.url`, `.website`) shows its target, icon, working folder and hotkey.

| What is found | Rating |
|---|---|
| A `file:` or `javascript:` target, or an icon on a network share | `critical` |
| A target on a network share | `high` |
| Any other icon file | `high` |
| A raw IP address, an unusual port, a URL shortener | `medium` |
| A plain web link | `low` |

## macOS scripts, property lists & installers

### AppleScript and JXA

| File | What you see |
|---|---|
| `.applescript`, `.jxa` | The source, syntax-highlighted |
| `.scpt` compiled script | The source and the strings recovered from it |
| `.scptd` script bundle | A note only: open the `main.scpt` inside it |

| What the script does | Severity |
|---|---|
| Asks for a password with hidden input, reads the Keychain or a browser's cookie and login stores | `critical` |
| Runs a shell command it rebuilds from character codes | `critical` |
| Runs a shell command (`do shell script`), asks for administrator rights, asks for text in a dialog, sends keystrokes | `high` |
| Adds a login item, a LaunchAgent or a cron job, captures the screen, injects JavaScript into a browser | `high` |
| JXA: starts a process or reaches the network through the Objective-C bridge, calls `eval` | `high` |
| Uses System Events or the clipboard, downloads with `curl`, opens a URL, holds long Base64 strings | `medium` |

The file's rating counts these detections:

| Detections | Rating |
|---|---|
| One `critical` | `critical` |
| Two `high`, or one `high` and two `medium` | `high` |
| One `high`, or three `medium` | `medium` |

- A YARA rule can rate the script higher than this count: a login item, a screen capture or any use of System Events makes it `high`.
- URLs, IP addresses, file paths and domains in the script are indicators.
- Handlers that run by themselves, such as `on run`, `on open` and `on idle`, are listed.

### Property lists

XML and binary property lists open as an expandable tree, **🌳 Property Tree**. Loupe names what the list is for: a LaunchAgent or LaunchDaemon (a program macOS starts by itself), a login item, an app's `Info.plist`, a URL scheme handler, entitlements.

| What is found | Severity |
|---|---|
| A launch item that runs a shell, `DYLD_INSERT_LIBRARIES` in its environment, netcat | `critical` |
| `osascript`, `curl` or `wget` as the program | `high` |
| A hidden label (it starts with a dot), or restart-if-killed with start at load | `high` |
| A launch item with a path in a temp or shared folder, or with Base64 | `high` |
| A script interpreter, a short start interval, a temp path or Base64 in any other list | `medium` |
| A privacy permission key, such as camera, microphone or screen capture | `medium` |

- Detections are counted as for [AppleScript](#applescript-and-jxa).
- A YARA rule can rate the list higher than the count. Most `high` findings above match one, so a launch item with a single `high` finding is usually `high`.
- A launch item whose file name contains `LaunchDaemon` is read as a LaunchDaemon, which runs as root: `medium` becomes `high`.
- A LaunchAgent that only starts an app at load is `low`. A registered URL scheme is `medium`.
- A binary property list whose counts claim more than its bytes hold, or whose objects name each other into billions of nodes, is read to its [limits](../security/program-reader-limits.md#readers-on-the-pages-thread). **Analysis incomplete** says what was not read.

### Disk images (DMG)

Loupe reads the image's header and partition table. It does not unpack the file system (HFS+, APFS), so there is no file list and nothing to open, and the analysis says so.

| What is found | Rating |
|---|---|
| An encrypted image: nothing in it can be inspected | `high` |
| The path of an `.app` bundle, found in the image's bytes | `high` |
| An `.app` beside an Applications shortcut (the drag-to-install layout), or a hidden `.app` | `high` |

Each `.app` path is an indicator, and so are the URLs found in the image. An image with none of these is `low`.

### Installer packages (PKG)

- **You see** the package identifier, version, install location and signature, the `Distribution` or `PackageInfo` XML, and the file tree.
- **Install scripts** are marked **INSTALL SCRIPT**. Click any file to open it.
- **Every file is analysed** in the background, with its verdict on its row.
- **A component's `Payload`**, the program being installed, is listed as not analysed. So is a file compressed with bzip2.

| What is found | Rating |
|---|---|
| A `preinstall` or `postinstall` script | `high` |
| Scripts that run as root | `high` |
| A LaunchAgent or LaunchDaemon property list among the files | `high` |
| A script that pipes a download into a shell | `high` |
| Only older script names, such as `preflight`, `postflight` or `InstallationCheck` | `medium` |
| No signature | `medium` |

### `.app` bundles in a ZIP

- A ZIP that holds a macOS `.app` bundle is `high`. Each bundle's path is an indicator.
- A hidden bundle (its name starts with a dot) and a bundle with a program but no code signature each get a `high` row of their own.

### Web links (`.webloc`)

A `.webloc` link shows its target. A `file:` target is `high`; a raw IP address, an unusual port or a URL shortener is `medium`.

## Limits

The background analysis of the files inside a PKG has [limits](../security/scan-and-tool-limits.md#contents-scan). A file past one says "not analysed": open it to analyse it.
