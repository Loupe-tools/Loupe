# .NET, Python, AutoIt and Go programs

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Native binaries (PE / ELF / Mach-O), in 3 pages: [Native binaries (PE / ELF / Mach-O)](native-binaries.md) · [What a program carries](what-a-program-carries.md) · **.NET, Python, AutoIt and Go programs**

Some programs are a runtime with the real program stored inside it as data: a .NET assembly, a Python program packed by PyInstaller, a compiled AutoIt script. Loupe reads that data, shows what the program is made of, and lists what it holds as files inside.

A Go program holds no such files, but it records how it was built.

```mermaid
flowchart LR
  N[".NET"] --> F["Files inside"]
  Y["Packed Python"] --> F
  A["Compiled AutoIt"] --> F
  N --> C["Facts: cards<br/>and the report"]
  Y --> C
  A --> C
  G["Go"] --> C
  F --> V["A verdict<br/>for each"]
```

## What the four share

- **A file inside is analysed by its bytes**, in the background. Its verdict is on its row, and a click opens it.
- **The program is rated at least as high as its worst file inside.** Its imports, overlay and signature are still checked as on [Native binaries](native-binaries.md).
- **The facts are in the cards and in the report.**
- **What could not be read is said** as analysis incomplete: the program is never left looking clean.
- **Limits apply.** At one, the findings say what was read only in part (`info`): see [Limits on what is read from programs](../security/program-reader-limits.md).
- **Other files in a program** (resources, overlay, gaps) are on [What a program carries](what-a-program-carries.md).

## .NET programs

| Question | Answer |
|---|---|
| What is recognised | A PE with .NET metadata, and the native launcher `dotnet publish` writes, with or without a single-file bundle |
| Files inside | Embedded resources, the byte arrays and streams of a `.resources` container, Costura.Fody assemblies, large array initialisers; every file of a bundle (assemblies, `deps.json`, `runtimeconfig.json`, native libraries) |
| Cards | The **🔷 .NET** cards below for an assembly, **🔷 .NET Apphost** for a launcher |
| How it is rated | Being .NET, a protector or a sign of one is a note that does not raise the verdict. Damaged metadata is analysis incomplete, `medium` |
| What is not done | Method code is not shown or decompiled: Loupe lists what it calls and which strings it loads |

| Card | What it shows |
|---|---|
| **Assembly** | Name, version, public key token, MVID, target framework, attributes, referenced assemblies, the entry point by name, the kind of program (WinForms, WPF, Windows service, ASP.NET …) |
| **Protection** | Each protector and each sign of one, with its evidence |
| **Calls** | The members it references in other assemblies, by type; its P/Invoke declarations; what the entry point reaches |
| **Strings** | Each string literal, with the methods that load it |
| **Types** | Namespaces, and each type's kind, base type and member counts |
| **Resources** | Each resource and what it holds; array initialisers with their size, entropy and first bytes |
| **CLR Header** | The runtime version and the IL-only, mixed-mode and strong-name flags |

- **String literals are scanned** by the indicator sweep, the decoders and YARA: a Base64 program or an encoded PowerShell command in one comes out as a decoded layer.
- **Calls analysts look for first** are listed with their callers: downloading, loading code, starting processes, decoding, registry, WMI and the like.
- **P/Invoke declarations** go through the same import and capability rules as a native program's import table.
- **Protectors named** by their markers: ConfuserEx, Dotfuscator, SmartAssembly, Babel, Crypto Obfuscator, Agile.NET, Yano, Goliath, Spices.Net. Costura.Fody is named as the packer it is.
- **Signs that name no protector**: `SuppressIldasm`, obfuscator settings, unreadable or generated names, encrypted method bodies, metadata that compilers do not write.

## Python packed into a program

| Question | Answer |
|---|---|
| What is recognised | PyInstaller 2.0 to 6.x in a PE, ELF or Mach-O; py2exe in a PE; Nuitka, by name only |
| Files inside | Entry scripts and modules as `.pyc` files, and the binaries, data and zips bundled with them |
| Cards | **🐍 PyInstaller** (or **py2exe**, **Nuitka**), **🐍 Files inside**, **🐍 Modules** |
| How it is rated | A PE that holds PyInstaller's markers is `medium`, by a YARA rule (`PE_PyInstaller_Packed`) |
| What is not done | Code is not turned back into Python source, and a Nuitka payload is not unpacked |

Each `.pyc` is read like one opened on its own ([Python bytecode](scripts-java-web-images.md)): its strings reach the indicator sweep, the decoders and YARA.

| Packer | What Loupe does |
|---|---|
| PyInstaller | Lists every member of its archive and every module of its module store (the PYZ) |
| PyInstaller, its archive's magic changed to keep extraction tools off | Still finds the archive, and says so |
| PyInstaller, modules encrypted with `--key` | Decrypts them with the key the archive carries; without it, analysis incomplete, `medium` |
| py2exe | The code of the `PYTHONSCRIPT` resource is one `.pyc`; its modules are in a zip appended to the program, or beside it |
| Nuitka | Names the program; a onefile payload (zstd) is said not to be unpacked: analysis incomplete, `medium` |

- **The card names** the PyInstaller and Python versions, the entry scripts with their imports, runtime options, and how many modules each group has.
- **Module groups**: the program's own, dependencies, PyInstaller's, and the standard library. The program's own are the packages its entry scripts import that are not the standard library or a well-known distribution.
- **The program's own code is analysed first**: entry scripts, the files bundled beside them, then its modules.
- **Standard library modules** are counted and listed, not analysed one by one.

## Compiled AutoIt scripts

A program built by Aut2Exe is the AutoIt interpreter with the script added.

| Question | Answer |
|---|---|
| What is recognised | The script data in a PE's `SCRIPT` resource (AutoIt 3.3.10 and later), appended to the PE (earlier releases), or as a bare `.a3x` file |
| Files inside | `script.au3`, the script as source text, and each file it carries for `FileInstall` |
| Cards | **⚙️ AutoIt compiled script**, **⚙️ AutoIt script**, **⚙️ Files inside**, **⚙️ AutoIt entries** |
| How it is rated | A PE that holds AutoIt's markers is `high`, by a YARA rule (`PE_AutoIT_Compiled`). What the script does is rated on `script.au3` |
| What is not done | Comments and layout do not come back: the compiler does not store them |

| Generation | AutoIt release | How the script comes back |
|---|---|---|
| EA06 | 3.2.6 and later | Rebuilt from its tokens, one line per line of the script |
| EA05, EA04 | 3.2.0 to 3.2.5, 3.0 and 3.1 | The source text as it was written |

A script rebuilt from tokens:

- Names come back in upper case, because the compiler keeps no case. Built-in functions, macros and keywords have their documented case.
- A token that source code cannot write is shown between « », so it cannot be read as code.
- A string that holds line breaks is shown as an expression. Its value is in `strings.txt`, a file inside, so the decoders and YARA read it whole.

The script is analysed as a file inside, as AutoIt:

- Every YARA rule that reads plain text reads it, except three that would misread AutoIt as JavaScript, HTA or VBScript.
- Three AutoIt rules rate what it does (the first three rows below). They read only a script taken out of a compiled program: a `.au3` file opened on its own is plain text.

| What is found | Rating |
|---|---|
| A download and a program started | `medium` |
| A download into temp, AppData or Public, then a program started | `high` |
| A registry Run key written | `high` |
| A script that holds what the compiler does not write | `medium` |
| More than one script: the interpreter runs one, and the file does not say which | `medium`; each is analysed |
| A script, entry or carried file that does not read; a checksum that does not match; bytes left unexplained where a script can sit | Analysis incomplete, `medium` |

- **Every place a script can sit is checked**: each resource named `SCRIPT`, the interpreter's overlay, a whole `.a3x`. A decoy that reads cannot hide a script beside it.
- **A changed header is still found**, and said: the 16-byte signature or the `AU3!EA06` magic.
- **The bare interpreter** (`AutoIt3.exe`) is named as such only when it has no `SCRIPT` resource and nothing appended.
- **The cards show** the generation, where the data sits, the directives (`#RequireAdmin` …), the functions defined and called, and each entry's name, path when compiled, sizes, checksum and times.

## Go programs

| Question | Answer |
|---|---|
| What is recognised | The build info the Go linker writes into a PE, ELF or Mach-O |
| Files inside | None |
| Cards | **🐹 Go Build Info**, **🐹 Go Dependencies** |
| How it is rated | Being a Go program is a fact, not a finding. A second build-info header is `medium` |
| What is not done | A program that is Go by its sections alone, with no build-info header, is only named |

The build info is read as `go version -m` reads it, so the values are the ones Go's own tool shows:

- The Go version, the main package, and the main module with its version and checksum.
- Every dependency with its version, its checksum and the module that replaces it.
- The build settings: `-ldflags`, `CGO_ENABLED`, `GOOS` / `GOARCH`, the version control system, its revision and commit time, and whether the tree was modified.

| Case | What Loupe does |
|---|---|
| Go's own tool would show nothing | Says why (analysis incomplete, `info`), and shows no values Go would not |
| Another build-info header that reads, but is not the one Go reads (a decoy) | A `medium` finding that names both |
