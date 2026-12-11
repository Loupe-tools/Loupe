# Installer limits

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 7 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · [Archive and codec limits](archive-and-codec-limits.md) · **Installer limits** · [Limits on what is read from programs](program-reader-limits.md) · [Readers on the page's thread](page-thread-reader-limits.md) · [Script evaluator limits](script-evaluator-limits.md)

A hostile installer tries to exhaust whatever reads it: setup data that decodes without end, entries by the million, values megabytes long, or what it runs hidden behind what it lists. These limits bound Loupe's readers of NSIS and Inno Setup installers.

Their files are decoded under the [archive and codec limits](archive-and-codec-limits.md).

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
- The listing as a file inside that is cut for the contents scan is a row, at info.
- That cut also leaves the payload listed and rated as it is, beside its files.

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
- A read that stops short anywhere leaves the payload listed and rated as it is, beside its files. That covers an entry, a text or image, the script, the listing cut for the contents scan, or a file over `INNER_MAX_FILE_BYTES`.
- The texts, messages and images of the setup data are analysed after the files the installer installs.
- An imported function and its DLL are written in the listing as two values, beside the name the script calls it by.

