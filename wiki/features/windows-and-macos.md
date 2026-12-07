# Windows and macOS formats

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The Windows and macOS files that are neither programs nor documents: shortcuts, installers, app packages, settings files, AppleScript and property lists. For each one: what Loupe shows, what it flags and how it rates it.

- Programs are on [Native binaries](native-binaries.md), scripts on [Scripts, Java, web & images](scripts-java-web-images.md), archives on [Archive drill-down](archives.md).
- A rating below is what the format's analyser and its [YARA rules](cross-cutting-analysis.md#yara-rules) give. A decoded payload or a file inside can raise the [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about) further.
- The YARA rules for suspicious commands scan the text formats on this page too.

## Windows

### Shortcuts (LNK)

- **What it runs**: target, arguments, working folder, icon and hotkey, and the whole command line under **Reconstructed Command**.
- **Where it was made**: timestamps, and the name and MAC address of the computer that created it.
- Every path, the arguments, the computer name and the MAC address are [indicators](glossary.md) of their own.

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

### Windows Installer (MSI)

An MSI is rated by what its custom actions run, not for being an installer.

- **You see** its summary properties, its database tables, and every stream in the file with **🔍 Open** to analyse it.
- **The files it carries**, such as custom-action DLLs, scripts and icons, are [files inside](glossary.md): each gets a verdict on its row.
- **A script kept in the database** is listed as a file inside too.

| A custom action that | Rating |
|---|---|
| Downloads and runs, or runs encoded PowerShell | `critical` |
| Runs a command line through PowerShell, `mshta`, `certutil`, `bitsadmin`, `curl` or a Unix shell | `high` |
| Starts a program from a temp folder | `high` |
| Runs JScript or VBScript, or runs a script file or a DLL through its host | `medium` |
| Calls a DLL in the package that does not use Windows Installer | `medium` |
| Runs anything else, such as the product's own programs | `low` |

- **Listed, not rated**: a CustomAction or Binary table, services, registry writes, a missing signature.
- **An encoded-command marker** anywhere in the file, such as `-EncodedCommand`, is `high`.
- **The signature** is reported as present or missing. Loupe does not verify it.
- **An embedded cabinet**, the program being installed, is listed as not analysed. Open it to analyse it.
- **A very large installer** opens as a summary of its properties and tables.

### ClickOnce

A `.application` or `.manifest` file tells Windows where to fetch a .NET app and what the app may do.

- **You see** its identity and publisher, the codebase (the URL it installs from), the entry point and the trust it requests.
- Also whether it is signed and by whom, and the assemblies it depends on.

| What is found | Rating |
|---|---|
| A full-trust app with an AppDomainManager override, delivered over HTTP or from a throwaway host | `critical` |
| An AppDomainManager override: the app loads a named assembly as it starts | `high` |
| A codebase on a tunnelling, dynamic-DNS or paste host | `high` |
| A codebase over plain HTTP | `medium` |
| Full trust alone (most ClickOnce apps request it), or a raw-IP codebase alone | `low`; `medium` together |
| No signature | Listed, not rated |

### MSIX, APPX and App Installer

Packages (`.msix`, `.appx`), bundles (`.msixbundle`, `.appxbundle`) and standalone `.appinstaller` files.

- **You see** the identity and publisher, the capabilities, the applications with their entry points and extensions, and the manifest.
- **The signer is compared** with the publisher the manifest names. A mismatch means the package was re-signed or repackaged.
- **The files in a package** are files inside: click one to open it, and each gets its own verdict.

| What is found | Rating |
|---|---|
| A command alias under a common name, such as `python.exe`, `curl.exe` or `powershell.exe` | `high` |
| A claim on the `http`, `https`, `ftp` or `file` protocol | `high` |
| An App Installer file that fetches its package over plain HTTP, or from a tunnelling or dynamic-DNS host | `high` |
| A signer that is not the manifest's publisher, or a malformed signature | `medium` |
| A capability to elevate, to manage other packages or to run system services | `medium` |
| A start at sign-in, broad file access, silent or forced updates | `medium` |
| Full trust (`runFullTrust`, `Windows.FullTrustApplication`): ordinary for a desktop package | `low` |
| No signature | Listed, not rated |

Problems are counted by kind, as for [programs](native-binaries.md#how-it-is-rated): a re-signed package that can also elevate is `high`.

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
| Any other icon file | `high` |
| A raw IP address, an unusual port, a URL shortener | `medium` |
| A plain web link | `low` |

A macOS `.webloc` link shows its target. A `file:` target is `high`.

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

- URLs, IP addresses, file paths and domains in the script are indicators.
- Handlers that run by themselves, such as `on run`, `on open` and `on idle`, are listed.

### Property lists

XML and binary property lists open as an expandable tree, **🌳 Property Tree**. Loupe names what the list is for: a LaunchAgent or LaunchDaemon (a program macOS starts by itself), a login item, an app's `Info.plist`, a URL scheme handler, entitlements.

| What is found | Severity |
|---|---|
| A launch item that runs a shell, `DYLD_INSERT_LIBRARIES` in its environment, netcat | `critical` |
| `osascript`, `curl` or `wget` as the program | `high` |
| A hidden label (it starts with a dot), or restart-if-killed with start at load | `high` |
| A script interpreter, a path in a temp or shared folder, Base64, a short start interval | `medium` |
| A privacy permission key, such as camera, microphone or screen capture | `medium` |

- Detections are counted as for [AppleScript](#applescript-and-jxa). A LaunchDaemon runs as root, so one that would be `medium` is `high`.
- A LaunchAgent that only starts an app at load is `low`. A registered URL scheme is `medium`.

### Disk images (DMG)

Loupe reads the image's header and partition table. It does not unpack the file system, so there is no file list and nothing to open.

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

## Limits

The background analysis of the files inside an MSI, a PKG or an app package has [limits](../security/parser-limits.md). A file past one says "not analysed": open it to analyse it.
