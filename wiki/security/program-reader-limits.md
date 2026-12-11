# Limits on what is read from programs

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 7 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · [Archive and codec limits](archive-and-codec-limits.md) · [Installer limits](installer-limits.md) · **Limits on what is read from programs** · [Readers on the page's thread](page-thread-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

A hostile program claims billions of items, unpacks to gigabytes, or puts decoys in front of its real code. These limits bound Loupe's readers of Java archives, of .NET, Python, AutoIt and Go programs, of the files a program carries, and of which wrapper it is.

- What each reader shows: [Java archives and class files](../features/java.md), [.NET, Python, AutoIt and Go programs](../features/dotnet-python-autoit-go.md).
- Constants are in `PARSER_LIMITS` (`src/constants.js`) unless a file is named.
- The limits of the contents scan (`INNER_*`) are on [their page](scan-and-tool-limits.md#contents-scan), and the archive budget is on [Parser limits](parser-limits.md).
- Installer payloads are on [Installer limits](installer-limits.md); self-extractors on [Archive and codec limits](archive-and-codec-limits.md#7-zip-self-extractors).

## What the readers keep to

- **The bytes decide, not the headers.** The .NET, Python, AutoIt and Go readers check every offset, length and count against the bytes that are there before they use it. A declared size allocates nothing.
- **Files inside are listed, not unpacked.** Except where a table below says so, one is unpacked only when the contents scan or a click reads it, and no further than `INNER_MAX_FILE_BYTES` (32 MiB).
- **A cap on what a card lists** (`*_MAX_LISTED`, Go's dependencies and settings) cuts the list only. The counts stay exact.

## What happens at a limit

- Reading stops there. What was read is analysed and shown as usual.
- An **Analysis incomplete** row says what was not read, and why. Its severity depends on the cause.
- Some caps cut without a row: files inside past `PY_MAX_PAYLOADS`, or past `DOTNET_MAX_MEMBERS` in resources and arrays; Python text past `PY_TEXT_BYTES`; .NET custom attribute rows and followed methods past their caps.
- .NET resources past `DOTNET_MAX_LISTED` are not read, also without a row.

**Raises the verdict to at least medium:**

- Java classes that were not read, whatever stopped the reading.
- Damaged data: .NET metadata, Python code or AutoIt script data that does not read.
- A `.pyc` with more objects, code objects or nesting than its caps: it is not read.
- A compressed PYZ that inflates past its cap: its modules are not read.
- A .NET `.resources` container or single-file bundle with more entries than its cap.
- An AutoIt entry whose name or path is over its cap: the list ends there.
- Bytes left unread where an AutoIt script can sit, also when a cap is the reason.
- A further AutoIt script, when the scripts before it used up the caps.

**Noted, verdict unchanged (`info`):**

- Every other cap that leaves a row.
- Go build info that does not read.
- The archive budget running out, or a carried file too large to analyse.

## Java classes

Every class of a JAR, WAR or EAR is read for what its code does.

| Constant | Value | What it stops |
|---|---|---|
| `JAR_MAX_CLASSES` | 30,000 | An archive of endless class files |
| `JAR_MAX_CLASS_BYTES` | 128 MiB | Classes that inflate to gigabytes |
| `JAR_CLASS_TIME_MS` | 12 s | Classes that are slow to read |

- The classes a launcher starts are read first, then the classes they call, then classes in small packages, then the rest. Decoy classes in front cannot push the real code past a cap.
- The byte cap holds whatever size a header declares: a class that inflates past what is left of it is dropped.
- The findings say how many classes were not read. A class read only in part counts as one.

## .NET metadata

| Constant | Value | What it bounds |
|---|---|---|
| `DOTNET_TIME_MS` | 12 s | The walk of the string literals and the scan of method code (IL) |
| `DOTNET_MAX_IL_BYTES` | 64 MiB | Method code scanned for the calls it makes and the strings it loads |
| `DOTNET_MAX_STRINGS` | 100,000 | String literals read |
| `DOTNET_TEXT_BYTES` | 4,194,304 characters | Literal and resource text given to the indicator sweep, the decoders and YARA |
| `DOTNET_MAX_ROWS_READ` | 2,000,000 | Custom attribute rows read for a protector's markers |
| `DOTNET_MAX_REACH` | 20,000 | Methods followed from the entry point |
| `DOTNET_MAX_RESOURCE_ENTRIES` | 10,000 | Entries read from one `.resources` container |
| `DOTNET_MAX_LISTED` | 2,000 | Types, API types, P/Invokes and resources listed, each |
| `DOTNET_MAX_MEMBERS` | 1,000 | Files inside listed for the contents scan, and files read from a single-file bundle |
| `DOTNET_ARRAY_MIN_BYTES` | 4,096 bytes | Not a cap: an array initialiser this large is listed as a file inside |

- The metadata and the resources are read no further than the section that holds them.
- A type nested more than 16 deep, or named in more than 1,024 characters, is left unnamed.

## Python code and PyInstaller archives

A `.pyc` file, and the code a packer keeps:

| Constant | Value | What it bounds |
|---|---|---|
| `PY_MAX_OBJECTS` | 2,000,000 | Objects read from one piece of code, and the constants and names listed from it |
| `PY_MAX_CODE_OBJECTS` | 20,000 | Code objects (functions, classes, lambdas) read, and listed |
| `PY_MAX_DEPTH` | 200 | Objects nested inside each other |
| `PY_MAX_STRINGS` | 100,000 | Distinct string constants kept |
| `PY_TEXT_BYTES` | 4,194,304 characters | String text given to the indicator sweep, the decoders and YARA |
| `PY_MAX_LISTED` | 2,000 | Names, strings and nested code objects listed per code object |
| `PY_MAX_PAYLOADS` | 200 | Files inside listed per code file |
| `PY_PAYLOAD_MIN_BYTES` | 4,096 bytes | Not a cap: a bytes constant this large is listed as a file inside |
| `PY_NESTED_BYTES` | 8 MiB | Compressed code inflated from one bytes constant |

- A reference must name an object already read in full, so the data cannot loop.
- An object used by reference is counted each time it is used. A few kilobytes of references cannot spell out billions of constants.
- While the file is analysed, compressed code in a bytes constant is inflated only as far as its first bytes.
- Imports are read from the bytecode. Nothing is executed.

A PyInstaller archive and its module archive (PYZ):

| Constant | Value | What it bounds |
|---|---|---|
| `PYI_MAX_ENTRIES` | 100,000 | Archive members read from the table of contents |
| `PYI_MAX_PYZ_MODULES` | 100,000 | Modules read from the PYZ's table of contents |
| `PYI_MAX_PYZ_BYTES` | 128 MiB | A compressed PYZ inflated |
| `PYI_MAX_MEMBERS` | 2,000 | Files and modules listed for the contents scan |

- Past `PYI_MAX_ENTRIES` the table is still walked for scripts, modules and the PYZ. Junk entries in front cannot hide them.
- A member whose data lies outside the archive is listed as unreadable.
- Entry scripts are read for their imports up to the first 64, and 64 MiB inflated.

## Compiled AutoIt scripts

This reader runs on the page's own thread, where no timer can stop it. Its caps are its only bound, and every loop has one.

Finding the script data and listing its entries:

| Constant | Value | What it bounds |
|---|---|---|
| `AUTOIT_MAX_CANDIDATES` | 64 | Places that look like a script header tried |
| `AUTOIT_MAX_PROBES` | 65,536 | Encrypted markers tried in the search for entries whose header was changed |
| `AUTOIT_MAX_SCRIPT_DATA` | 16 | Lists of script data read in one file |
| `AUTOIT_MAX_ENTRIES` | 10,000 | Entries read, all lists together |
| `AUTOIT_MAX_NAME_CHARS` | 4,096 characters | The name or path one entry may claim |
| `AUTOIT_MAX_NAME_BYTES` | 16 MiB | Names and paths decrypted: one budget for the search, one for the lists read |

- An entry whose data runs past the end of the file is listed as unreadable.

Unpacking the script and writing it as text:

| Constant | Value | What it bounds |
|---|---|---|
| `AUTOIT_MAX_SCRIPT_BYTES` | 32 MiB | Scripts unpacked, all scripts together |
| `AUTOIT_MAX_CHECK_BYTES` | 64 MiB | Stored data decrypted: the scripts, and each carried file to check its checksum and its compressed stream |
| `AUTOIT_MAX_LINES` | 4,000,000 | Lines of script text written |
| `INNER_MAX_FILE_BYTES` | 33,554,432 characters | Script text written, so what is shown is what the contents scan analyses |
| `AUTOIT_MAX_STRING_CHARS` | 1,048,576 characters | One string as written in the script text |
| `AUTOIT_MAX_LISTED` | 2,000 | Functions, directives and built-in calls listed, each |
| `AUTOIT_MAX_MEMBERS` | 2,000 | Files listed for the contents scan |

- A string over its cap is shown by its head, ending in «…». Its value goes to `strings.txt`, which holds up to `INNER_MAX_FILE_BYTES` characters.

## Go build info

| Constant | Value | What it bounds |
|---|---|---|
| `GO_MAX_MARKERS` | 1,000 | Build-info markers looked at |
| `GO_MODINFO_MAX_BYTES` | 1 MiB | Module text read |
| `GO_MAX_DEPS` | 5,000 | Dependencies kept |
| `GO_MAX_SETTINGS` | 200 | Build settings kept |
| `GO_FIELD_MAX` | 2,048 characters | One path, version, checksum or setting |

- Of other build-info headers in the program, the first 8 are named, each with at most 64 KiB of module text parsed.

## Which wrapper a program is

Which wrapper a program is (`src/exe-wrappers.js`) is read from fixed places: the start of the overlay, a named section, a resource, the file's last bytes, the entry point. Its constants are in that file.

| Constant | Value | What it bounds |
|---|---|---|
| `MAX_HITS` | 64 | Places a marker is looked at in the data sections, in one pass over them |
| `NSIS_BLOCKS` | 4,096 | Blocks of an NSIS payload walked for a stored 7z archive |
| `SFX_CONFIG_END` | 1 MiB | Where a 7-Zip self-extractor's configuration must end, as its stub reads it |
| `SEVENZ_NEXT_MAX` | 64 MiB | A 7z archive's next header, checked by its CRC |
| `SEVENZ_NAMES` | 4,096 | Names read from that 7z file list, within its own caps |

- Every offset and size is checked against the file. A field that does not land names nothing, and a payload is never shown past the file.
- The cost is one pass over the file per marker, whatever the section table claims.
- Its rows are `info`.

## The files a program carries

A PE, ELF or Mach-O lists the files in its resources, its overlay and its gaps. [What a program carries](../features/what-a-program-carries.md) says what is listed, what is not, and in which order.

| Constant | Value | What it bounds |
|---|---|---|
| `EXE_MAX_MEMBERS` | 2,000 | Files listed for the contents scan, all readers together |
| `EXE_RESOURCE_MIN_BYTES` | 16 KiB | Not a cap: resource data that is neither a recognised format nor text is listed as a file from this size |
| `SMALL_KEEP` (`exe-contents.js`) | 64 | Pieces under 16 KiB listed of each kind, the largest; the rest are counted |
| `PIECES_SEEN_MAX` (`exe-contents.js`) | 65,536 | Stretches of bytes looked at, in file order |
| `CERT_ENTRIES_MAX` (`exe-contents.js`) | 4,096 | Entries walked in a PE's certificate table |
| `CERT_DOUBT_MAX` (`exe-contents.js`) | 4 | Places in that table where no entry header reads, from each of which the rest of it is listed |

- A PE's resource directory is walked three levels deep, as the loader walks it: at most 128 types, 256 names per type, 16 languages per name and 512 resources, plus 64 resources over 50 MiB (`pe-renderer.js`).
- A fourth level is not followed, so a directory that points back at itself cannot loop.
- Listing a file reads at most 64 KiB of it, plus 8 KiB for a fingerprint.
- Resources that share bytes are listed once per byte range and charged once.
- Each file listed is an entry of the archive budget. Its bytes count when the contents scan may read them.
