# Archive and codec limits

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 6 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · **Archive and codec limits** · [Limits on what is read from programs](program-reader-limits.md) · [Readers on the page's thread](page-thread-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

A hostile archive tries to exhaust whatever opens it: kilobytes that unpack to gigabytes, a file list that never ends, data that takes minutes to decode. These limits bound Loupe's decoders, its readers of 7z, RAR 5, cabinet and damaged ZIP archives, and of self-extractor, NSIS and Inno Setup payloads.

The path of a file inside a 7z archive, the format with the most stages:

```mermaid
flowchart TD
  A["7z archive"] --> B["File list<br/>16 MiB, 5 s"]
  B --> C["Decoders<br/>128 MiB window<br/>1 GiB decoded"]
  C --> D["Files unpacked<br/>256 MiB"]
```

Every stage has a cap. When one is reached, reading stops and Loupe says what was not read. The files that came out go to the contents scan.

Constants are in `PARSER_LIMITS` (`src/constants.js`) unless a file is named. The limits every archive shares (`MAX_ENTRIES`, `MAX_UNCOMPRESSED`, the archive budget) are on [Parser limits](parser-limits.md), and the contents scan's on [its page](scan-and-tool-limits.md#contents-scan).

## What happens at a limit

- Reading stops there. The archive gets an **Analysis incomplete** row that names what was not read and why.
- Files unpacked before the stop are analysed as usual.
- Each file that was not reached says so on its row.

How much the row weighs depends on the cause.

**Raises the verdict to at least medium:**

- Damaged data: corrupt, cut short, or a 7z file that fails its checksum.
- A 7z file list that did not decode whole, unless the reason is encryption.
- More files than `MAX_ENTRIES` in a 7z archive or a cabinet.
- A cabinet file that lies past `MAX_UNCOMPRESSED` in its folder.
- An NSIS header or file that does not read, or payload bytes no file the script names is read from.
- NSIS strings read by a guess, where the installer's stub does not say how it reads them.
- Inno Setup setup data or a file that does not read, a failed checksum, or a layout chosen by a guess.
- Inno Setup chunk bytes that no file names, files that disagree about the chunk they are in, or a Pascal script whose code does not read whole.

**Noted, verdict unchanged (info):**

- A budget or a time limit reached while unpacking a 7z archive or a cabinet.
- A 7z method Loupe does not unpack, or a 7z folder over the folder limits below.
- A RAR 5 cap on blocks or files.
- An NSIS cap, clock or budget that stops its header, its script or its files.
- Data in an NSIS solid stream that no instruction of its script reads, or a whole stream no listed file is read from (by its packed size).
- A script listing longer than the background analysis reads of a text (NSIS and Inno Setup).
- An Inno Setup cap, clock or budget that stops its entries, its script's listing or its files.

Either way, the verdict, the Summary and the report list what was not read.

## Decoders

Loupe's decoders (LZMA, LZMA2, xz, bzip2, deflate, and the filters 7z puts around them) read 7z file lists and the files of 7z archives.

| Constant | Value | What it stops |
|---|---|---|
| `DECODE_MAX_WINDOW` | 128 MiB | A stream that declares a huge window (the history a decoder copies from) |
| `DECODE_LOAD_BYTES` | 1 GiB | Decompression bombs: the decode budget counts all output decoded for one opened file and everything inside it |

- A decoder never fails silently. It stops with a reason: `corrupt`, `truncated`, `window`, `budget`, `time` or `unsupported`.
- The contents scan and each analysis by the MCP server have a decode budget of their own.

## 7z archives

A 7z archive usually stores its list of files compressed, so Loupe decodes the list before it can show anything.

| Constant | Value | What it stops |
|---|---|---|
| `SEVENZ_HEADER_BYTES` | 16 MiB | A file list that decodes without end |
| `SEVENZ_HEADER_CODERS` | 4 | A long chain of decoding steps for the list |
| `SEVENZ_HEADER_MS` | 5 s | A list that is slow to decode or to walk |

- Past the size cap, the part that was decoded is listed.
- Loupe reads the list by 7-Zip's rules, so a crafted header cannot show 7-Zip one list and Loupe another.

7z packs files into folders: groups compressed as one stream. A file is decoded only when the contents scan reaches it or you open it.

| Constant | Value | What it stops |
|---|---|---|
| `SEVENZ_MEMBER_CODERS` | 8 | A long chain of decoding steps in one folder |
| `SEVENZ_MEMBER_HOLD` | 32 MiB | Output of one decoding step that another holds in memory |
| `SEVENZ_MEMBER_WINDOWS` | 144 MiB | The windows of all the decoders of one folder together |
| `SEVENZ_LIVE_BYTES` | 192 MiB | Decoder state kept between reads, all 7z archives together |

- A folder over one of the first three limits is not unpacked: its files are listed as such.
- Every byte decoded counts against the decode budget, including bytes decoded only to reach a file.
- A read also stops at the contents scan's time limits (`INNER_FILE_MS`, `INNER_TIME_MS`).
- Once a folder is read to its declared size, each of its decoders must be done: all of its packed data read and nothing more to give. One that is not is flagged, and Loupe does not read what follows.
- 7-Zip reports an error for such a folder too, except for a filter such as BCJ reading a packed stream longer than it needs.

## 7-Zip self-extractors

A 7-Zip self-extracting program carries a 7z archive and often a configuration block that says what to run once unpacked. Loupe finds both where 7-Zip's own stub finds them.

| Constant | Value | What it bounds |
|---|---|---|
| `SFX_ARCHIVE_MAX` (`exe-wrappers.js`) | 8 MiB | How far into the file the archive may start; the stub looks no further |
| `SFX_CONFIG_END` (`exe-wrappers.js`) | 1 MiB | How far into the file the configuration block is read, as the stub reads it |
| `CONFIG_PAIRS` (`sevenz-sfx.js`) | 500 | Settings of the block kept in the facts; the text file inside has them all |
| `VALUE_CHARS` (`sevenz-sfx.js`) | 2,000 | Characters of one setting kept in the facts |

- The archive's files are bounded by the 7z limits above and the archive budget, not by the cap on files a program lists.
- A block the stub would refuse is named in the facts with the reason, not read.
- The archive unpacked is the one the stub opens: the first, from the file's start, whose header checks out, even inside the program's image.

## NSIS installers

An NSIS installer keeps its script and strings in a compressed header block, and the files it installs in a data block. Loupe finds the payload where NSIS's own stub finds it, and decodes the header at once.

| Constant | Value | What it bounds |
|---|---|---|
| `NSIS_HEADER_BYTES` | 16 MiB | The header block decoded |
| `NSIS_HEADER_MS` | 5 s | Decoding it |
| `NSIS_SCRIPT_MS` | 2 s | Walking the scripts of the opened file and every installer inside it: files first, then listings |
| `NSIS_SCRIPT_CHARS` | 8,388,608 characters | One script listing kept |
| `STRING_CHARS`, `STRING_WORK` (`nsis-installer.js`) | 8,192 / 262,144 characters | One string resolved, and the characters looked at for it |
| `NAME_CHARS` (`nsis-installer.js`) | 2,097,152 characters | File names kept |
| `MEMO_CHARS` (`nsis-installer.js`) | 4,194,304 characters | Strings kept for reuse |

- At most `MAX_ENTRIES` files are listed. A list cut short by a cap or the clock leaves the payload listed as it is, beside its files.
- A listing stopped by the clock still lists every file; a row and a line in the listing say where it stopped.
- Its contents scan has a clock of its own, shared by every installer inside it.
- The uninstaller's icon data is read as it comes; only the uninstaller itself is kept.
- Nothing is decoded before a file is asked for. Bytes past a stream's end are flagged when the file read from it is read.
- A solid stream's end is read with its last file, at most `INNER_MAX_FILE_BYTES` more. Data no instruction reads is noted as the stream passes it.
- A solid stream no listed file is read from is not unpacked: its bytes are listed and rated like any other bytes past the program.
- The script as a file inside is at most `INNER_TEXT_BYTES`, what the contents scan analyses of a text. Its last line says where it was cut.
- A file is decoded only when the contents scan reaches it or you open it, under the decode budget, the archive budget and the scan's time limits.
- A solid installer is one stream: it is decoded once, front to back, in the order its files lie.

## RAR 5 listing

Loupe lists a RAR archive and reads only the files stored without compression, so these limits bound the listing.

| Constant | Value | What it stops |
|---|---|---|
| `HEADER_MAX` (`rar-renderer.js`) | 2 MiB | An oversized header; 2 MiB is RAR 5's own limit |
| `RAR5_NAME_MAX` | 2,048 bytes | A huge file name: a longer one is cut and flagged |
| `RAR5_NAMES_TOTAL` | 4 MiB | Megabytes of names: past it, names are cut to 64 bytes |
| 2 × `MAX_ENTRIES` | 20,000 | Blocks walked |
| `MAX_ENTRIES` | 10,000 | Files listed |

- A header cannot make Loupe read past its own bytes.
- A listing that stops early says where, and how many bytes were not walked: medium for broken structure or data after the end of the archive, info for a cap.

## Cabinet folders

A cabinet (`.cab`) keeps its files in folders, each a run of data blocks. Loupe unpacks folders that are uncompressed or MSZIP-compressed.

| Constant | Value | What it stops |
|---|---|---|
| `BLOCK_MAX` (`cab-renderer.js`) | 32 KiB | The output of one block; 32 KiB is the format's own limit |
| `MAX_UNCOMPRESSED` | 256 MiB | What is unpacked from one folder |
| `CAB_READ_MS` | 5 s | One slow read |
| `CAB_CHECKPOINT_WORK` | 1 MiB | Work repeated when files are read out of order |
| `CAB_FOLDER_READERS` | 4 | Folders that keep decoder state at once |
| `MAX_ENTRIES` | 10,000 | Folders read, and files listed |

- Listing a cabinet reads block headers, never data.
- A damaged block ends its folder there.

## Damaged and tricked ZIPs

Programs that open ZIP files disagree about one that is damaged, has data in front of it, or holds several archives. Loupe reads such a file each of those ways before it decides what the file is. [Archives](../features/archives.md) says what it then shows.

- This covers any file that starts with a ZIP signature or has a ZIP end record in its last 64 KiB.
- A damaged archive is rebuilt from the header in front of each entry, and the analysers read the rebuilt copy.
- Each byte is copied at most once, so a zip bomb built from overlapping entries rebuilds to about the size of the file.
- Content only another reader would show goes to the contents scan, under its limits.

| Constant | Value | What it bounds |
|---|---|---|
| `MAX_AGGREGATE_ENTRIES` | 50,000 | Entries walked |
| `MAX_AGGREGATE_DECOMPRESSED_BYTES` | 256 MiB | Bytes inflated to find where entries end |
| `INNER_MAX_FILE_BYTES` | 32 MiB | Bytes kept from entries that are cut short or broken, all together |

Readers of Office documents are bounded the same way:

| Constant | Value | What it bounds |
|---|---|---|
| `MAX_AGGREGATE_DECOMPRESSED_BYTES` | 256 MiB | Bytes inflated to check a workbook's compressed parts before the spreadsheet library reads them |
| `MAX_ENTRIES` | 10,000 | Parts of a workbook: one with more is not read |
| `MAX_PARTS` (`office-flat.js`) | 256 | Parts of an Office document saved as text |
| `MAX_VBA_SOURCE` | 16 MiB | VBA macros carved from a compound file (`.doc`, `.xls`, `.msi`) whose directory cannot be read, 1 MiB per module |

## Inno Setup installers

The setup data is decoded at once; a chunk of files, once, when a file is asked for.

| Constant | Value | What it bounds |
|---|---|---|
| `INNO_SETUP_BYTES` | 32 MiB | The setup data decoded |
| `INNO_SETUP_MS` | 5 s | Decoding and reading it |
| `INNO_SCRIPT_MS` | 2 s | Listing the Pascal scripts of the opened file and every installer inside it |
| `INNO_SCRIPT_CHARS` | 8,388,608 characters | The listing and facts one Pascal script keeps |
| `INNO_ENTRY_CHARS` | 1,048,576 characters | What one kind of entry keeps: `[Files]` four times this, minor kinds a quarter |

- At most `MAX_ENTRIES` files are listed.
- Each kind of entry has its own allowance, so cheap entries of one kind cannot crowd out `[Run]` or `[Registry]`.
- An entry or a script past its allowance is not listed, and a row says how many were left out.
- Values are whole in the listing; the card and the facts cut a long one and give its length.
- An installer keeps one chunk's decoder at a time.

