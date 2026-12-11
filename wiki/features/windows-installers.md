# Windows installers and packages

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The files that install software on Windows: Windows Installer packages (MSI), ClickOnce manifests, and MSIX, APPX and App Installer files. For each one: what Loupe shows, what it flags and how it rates it.

- Shortcuts, HTML Applications and settings files are on [Windows and macOS formats](windows-and-macos.md), programs on [Native binaries](native-binaries.md).
- Installers that are programs, such as NSIS and Inno Setup, are on [What a program carries](what-a-program-carries.md).
- A rating below is what the format's analyser and its [YARA rules](cross-cutting-analysis.md#yara-rules) give. A decoded payload or a file inside can raise the [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about) further.

## Windows Installer (MSI)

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
- **A custom action's command line** is kept and rated whole (up to 64 KiB; past that the analysis says the rest was not rated) and is the Command Line indicator's value; its URLs and paths are indicators too. One longer than a report value is a text of its own.
- **Actions not listed**, which set a property or a directory and run nothing, are counted. An action whose Binary entry the package does not hold says so.
- **A very large installer** opens as a summary of its properties and tables.

## ClickOnce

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

## MSIX, APPX and App Installer

Packages (`.msix`, `.appx`), bundles (`.msixbundle`, `.appxbundle`) and standalone `.appinstaller` files.

- **You see** the identity and publisher, the capabilities, the applications with their entry points and extensions, and the manifest.
- **The signer is compared** with the publisher the manifest names. A mismatch means the package was re-signed or repackaged.
- **The files in a package** are files inside: click one to open it, and each gets its own verdict.
- **A manifest Loupe cannot read** (damaged, or past 16 MiB) is said at `medium`, and the package's files are still analysed.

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

## Limits

The background analysis of the files inside an MSI or an app package has [limits](../security/scan-and-tool-limits.md#contents-scan). A file past one says "not analysed": open it to analyse it.
