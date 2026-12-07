# Native binaries (PE / ELF / Mach-O)

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

Native binaries (PE / ELF / Mach-O), in 3 pages: **Native binaries (PE / ELF / Mach-O)** · [What a program carries](what-a-program-carries.md) · [.NET, Python, AutoIt and Go programs](dotnet-python-autoit-go.md)

Open a Windows, Linux or macOS program and Loupe says what it is, what it can do and what looks wrong with it. The view is the same for all three formats: the verdict first, the detail in cards below it.

This page covers the program itself. The files it holds are on [What a program carries](what-a-program-carries.md), and what a .NET, Python, AutoIt or Go program adds is on [their page](dotnet-python-autoit-go.md).

## What you see

From the top of the view down:

| Part | What it gives you |
|---|---|
| Verdict band | The verdict, a risk score from 0 to 100, and one line on the program: signed or not, its kind, packer, overlay, number of capabilities |
| **Why this risk?** | Every reason behind the score |
| **⚠ Anomalies** | A chip for each thing that looks wrong, such as a packed section, an executable stack or an ad-hoc signature |
| **🎯 MITRE ATT&CK Coverage** | The techniques found, grouped by tactic, each id a link to attack.mitre.org |
| **🧬 Binary Pivot** | Hashes, signer and build details to search for elsewhere |
| Detail cards | Headers, security features, sections, imports, exports, signature, overlay, strings |

- A detail card is closed unless an anomaly points at it.
- Click a section or segment row to see its bytes as a hex dump.
- The sidebar repeats the verdict line, the pivot values and the anomalies under **Binary triage**, and the techniques under **MITRE ATT&CK**.
- The techniques are also listed by tactic in the report and the Summary.

## How it is rated

The verdict counts independent findings, not rows.

| What is found | Verdict |
|---|---|
| Any `critical` finding | critical |
| `high` findings of two or more kinds | high |
| `high` findings of one kind | medium |
| `medium` findings of two or more kinds | medium |
| Anything else | low |

- **Views of one fact count once.** A packer's section name, a writable and executable section, high entropy and an odd entry point are one finding: the program is packed.
- **Critical is for direct evidence only**: dumping LSASS memory or the SAM hives, deleting shadow copies, bytes appended after an Authenticode signature.
- **Listed, but never raising the verdict**: missing mitigations, a missing signature, entitlements, library search paths, a stripped or statically linked build, an odd timestamp, and imports that most software has.
- **The score does not set the verdict.** It only places the program within it.
- A YARA rule, a decoded payload or a file inside the program can raise the verdict further: see [Cross-cutting analysis](cross-cutting-analysis.md).

## PE, ELF and Mach-O: what each shows

| | PE (Windows) | ELF (Linux) | Mach-O (macOS) |
|---|---|---|---|
| Headers | PE32 and PE32+: COFF and optional headers, data directories, Rich header | ELF32 and ELF64, either byte order | 32 and 64-bit, universal binaries, load commands |
| Code and data | Sections | Segments, sections, notes | Segments and their sections |
| What it uses | Imports by DLL, delay-loaded imports | Linked libraries, imported symbols | Dynamic libraries, RPATH, imported symbols |
| What it offers | Exports | Exported symbols | Exported symbols |
| Signature | Authenticode certificates | None: the format has no signature | Code signature and entitlements |
| Security features | ASLR, DEP, CFG, SEH protection, Authenticode | RELRO, stack canary, NX, PIE, FORTIFY_SOURCE | PIE, stack canary, NX, ARC, hardened runtime, library validation, encryption |

- A PE also has cards for its resources and its TLS callbacks.
- Every section has its entropy. High entropy usually means packed or encrypted bytes.
- An import that attackers often use is marked. Click it to read what it does, why it is suspicious and its ATT&CK technique.

## Binary pivot hashes

The **🧬 Binary Pivot** card holds the values that find related samples. For every program it has the file's SHA-256, SHA-1 and MD5, the entry point, the overlay and the packer. The rest depends on the format:

| Row | PE | ELF | Mach-O |
|---|---|---|---|
| Import hash: equal for programs that import the same functions | imphash | A telfhash-style hash | An import hash and SymHash |
| Signer | Authenticode signer, or unsigned | None | Team ID, signer name, ad-hoc, or unsigned |
| Build details | Compile time, flagged when it looks faked; CLR runtime | Build ID | Bundle ID, SDK and minimum OS |

- A PE also has its RichHash, a fingerprint of the tools that built it.
- The import hashes and RichHash are in the card and under **Binary triage** in the sidebar, each with a copy button. They are not in the indicator list.

## Capabilities and ATT&CK

A capability is something the program is built to do, read from the functions it imports and the strings it holds. Each one carries an ATT&CK id.

| Behaviour | Examples |
|---|---|
| Code in another process | Process injection, process hollowing |
| Credential theft | LSASS memory dump, SAM hives, LSA secrets, Keychain files |
| Capture | Keystrokes, the screen |
| Persistence | Run key, scheduled task, service, launchd, cron, systemd |
| Evasion | Anti-debug, AMSI bypass, ETW patching |
| Execution and network | Fileless execution, download and execute, network clients |
| Impact | File encryption, shadow-copy deletion |

- A capability is reported only when every step of its technique is present.
- A rule runs only on the platform it describes.
- An ELF or Mach-O that imports `socket`, `dup2` and `exec` together is flagged as a reverse shell: high, or low in a program with many imports such as a shell or a daemon.

## Structure that looks wrong

The entry point is where the program starts. A TLS callback is code that Windows runs before it.

| What is found | Programs | Rating |
|---|---|---|
| A section or segment that is both writable and executable | PE, ELF, Mach-O | high |
| A known packer's section names | PE | high |
| Encrypted segments | Mach-O | high |
| Entry point outside every section | PE | high, T1027 |
| Entry point in a writable and executable section | PE | high, T1027.002 |
| TLS callback that reads the PEB, where Windows keeps its debugger flags | PE | high, T1546.009 |
| TLS callback in a writable and executable section | PE | medium, T1546.009 |

The **⏱ TLS Callbacks** card lists every callback; click one to see its first bytes.

### Library exports

| What is found | Rating |
|---|---|
| The library is named like a DLL that programs load from their own folder, such as `version.dll` (side-loading) | high, T1574.002 |
| The same name on a signed DLL whose version information gives that name | low: it is the genuine library |
| A PE export forwarded to a DLL outside the Windows core | medium for each |
| Half or more of a PE's exports have a number and no name | medium, T1027 |

## Overlay drill-down

The overlay is the bytes past the end of the program. The **📎 Overlay** card shows its size, its entropy, its SHA-256 and the format its first bytes give away.

- **Analyse overlay as a fresh file →** opens the overlay as a drill-down.
- The overlay's SHA-256 is an indicator in the sidebar.
- The files in the overlay are also listed as files inside the program: see [What a program carries](what-a-program-carries.md).

| Overlay | Programs | Rating |
|---|---|---|
| Exactly the Authenticode signature | PE | Not flagged |
| Bytes appended after the Authenticode signature | PE | critical, T1553.002 |
| Large, high-entropy and of no recognised format | PE without a signature, ELF, Mach-O | high, T1027.002 |
| Bytes after the last build of a universal binary | Mach-O | medium |

## Strings

The **🔤 Strings** card lists the ASCII and UTF-16 text in the program, with the telling strings grouped at the top. These become indicators in the sidebar:

| Kind of string | Severity |
|---|---|
| Mutex names, Windows named pipes, registry keys, UNC paths | medium |
| URLs, PDB paths, build-tree paths, Rust panic paths | info |

- Samples of one family often share a mutex name.
- PDB, build-tree and Rust panic paths name the machine and project that built the program.
- Each list is capped, and a row says when one was cut short.

## YARA rules

| Format | Rules for |
|---|---|
| PE | Packers, Cobalt Strike, Mimikatz, Metasploit |
| ELF | Packers, Mirai, cryptominers, reverse shells, LD_PRELOAD hijacking, rootkits, container escapes |
| Mach-O | Atomic / AMOS stealers and their password prompts, RATs, reverse shells, cryptominers, launchd persistence, TCC database access, fileless loading, VM detection |

A rule describes a whole construct, so an ordinary tool is not flagged for one API name. How YARA matches rate a file is on [Cross-cutting analysis](cross-cutting-analysis.md).

## What Loupe does not do

- **It never runs the program.** Code that a packer such as UPX only reveals at run time stays hidden: the program is flagged as packed.
- **It does not verify signatures.** It names the signer and shows the certificates, and the card says **signer present**, not that the signature is valid.

## When a program cannot be read

- A truncated or malformed program opens as its strings and a hex dump, with a notice that says why.
- Indicators, YARA rules and the decoders still run over those strings.
- The verdict says the analysis is incomplete.
