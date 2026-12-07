# Archive drill-down

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

An archive opens as a listing of the files it holds. Loupe unpacks the files it can, analyses each one in the background, and puts a verdict on its row. Click a row to open that file; the breadcrumb leads back to the archive.

```mermaid
flowchart LR
  A["An archive"] --> L["Listing"]
  L --> U["Files unpacked"]
  L --> K["Files not unpacked<br/>encrypted or<br/>unsupported"]
  L --> F["Flags on names<br/>and structure"]
  U --> S["Analysed<br/>verdict on the row"]
  K --> N["Row says<br/>not analysed"]
  S --> V["The archive's verdict"]
  N --> V
  F --> V
```

## What is unpacked

| Format | Unpacked and analysed | Not unpacked |
|---|---|---|
| ZIP | Stored and deflated entries | Entries packed another way, such as Deflate64, bzip2 or LZMA; encrypted entries until the password is known |
| 7-Zip | Copy, LZMA, LZMA2, BZip2 and Deflate, with the filters 7-Zip puts around them | Other methods, such as PPMd and zstd; AES-encrypted files |
| RAR 4 and 5 | Entries stored without compression | Compressed entries; encrypted entries |
| Cabinet (`.cab`) | Uncompressed and MSZIP folders | LZX and Quantum folders; files that continue from or into another cabinet of a set |
| TAR, `.tar.gz` | Every file | |
| gzip | The one file it holds | |
| Disk image (`.iso`, `.img`) | Every file of an ISO 9660 file system | An image with another file system, such as UDF only, is not listed |
| Folder, or several files dropped at once | Every file | |

- A file that is not unpacked keeps its row, marked 🔒 or "not analysed" with the reason.
- A ZIP entry packed another way has no row in the tree. The tally above the listing and the report count it as not analysed.
- An archive inside an archive is unpacked in turn.
- JAR, MSI, PKG, MSIX and browser-extension packages list their files the same way: see [Java](scripts-java-web-images.md), [Windows and macOS formats](windows-and-macos.md) and [Browser extensions](browser-extensions-and-npm.md).
- [Files inside files](cross-cutting-analysis.md#files-inside-files) says how a file that was not analysed counts in the archive's verdict.

## What you see

- **🌳 Tree** and **📋 Flat** views of the listing, with a search box. The flat view sorts by any column, **Verdict** included.
- **A verdict on each row**, and a tally above the listing.
- **Badges on a row**: `EXEC` for a program or script, `DOUBLE EXT` for a name such as `invoice.pdf.exe`, 🔒 for a locked file, 🔗 for a symbolic link and its target.
- **🔍 Open** on a row opens that file.
- **Warnings above the listing** for what the next section flags.

## What the listing flags

In a ZIP, TAR, 7-Zip, RAR or cabinet archive:

| What | Severity |
|---|---|
| A program, a script or a macro-enabled document, by its name | `high` |
| A double extension, such as `invoice.pdf.exe` | `high` |
| A Windows shortcut (`.lnk`) or an HTA | `high` |
| An entry that unpacks outside its folder: `..` in its path, or an absolute path (Zip Slip, CWE-22) | `high` |
| In a ZIP or TAR, a symbolic link that points outside the archive | `high` |
| An archive inside the archive, by its name | `medium` |

In a ZIP, and where noted a TAR:

| What | Severity |
|---|---|
| An entry that unpacks to more than 1,000 times its packed size (a zip bomb) | `high` |
| A macOS `.app` bundle, also in a TAR; a hidden or unsigned one is said as well | `high` |
| A set-user-ID, set-group-ID or world-writable entry | `medium` |
| A comment on the archive or on an entry | `info`; a URL in it becomes an indicator |
| A date before 1990 or more than a year ahead | `info` |

An archive that a program carries is rated by what its files do, not by their names: see [What a program carries](what-a-program-carries.md).

## Encrypted archives

An encrypted archive is `high` in each case below.

| Archive | What Loupe does |
|---|---|
| ZIP with a password (ZipCrypto) | Tries a list of common passwords. When one fits, it names the password, opens the archive and analyses the files. |
| ZIP, no password found | Lists the names and shows a box for your password. Programs and scripts among the names are flagged. |
| ZIP with AES encryption | Lists the names. Loupe cannot decrypt it. |
| 7-Zip with AES-256 | Lists the files unless the file list is encrypted too. Encrypted files are not unpacked. |
| RAR with encrypted headers | Says so. The content cannot be read. |

In a RAR 5 archive whose headers are readable, an encrypted entry stays locked.

## Format by format

### 7-Zip

- The file list is read as 7-Zip reads it, compressed or not, so Loupe lists the files 7-Zip would extract.
- `medium`: a list 7-Zip would refuse or reports a header error for, and a list that does not decode whole. What was read is listed.
- `medium`: a file that fails its CRC, or is cut short. It is analysed all the same, as far as it came out.
- A file packed with a method Loupe does not unpack is named on its row and on the archive.

### RAR

- The listing gives names, sizes, dates, and whether the archive is solid or one volume of a set (`medium`).
- NTFS alternate data streams are listed as `file:stream` and analysed.
- `medium`: an entry that RAR's own tools and other extractors read differently. Loupe analyses it if either would write it out as plain data.
- `medium`: a listing that stops at a broken header, and data after the end of the archive. The archive says where and how many bytes were not read.

### Cabinet

- `medium`: one cabinet of a split set, and a data block laid out as no cabinet writer lays one out.
- A damaged data block is named with the reason. The files before it in its folder are read; those from it on are not.

### TAR and gzip

- A `.tar.gz` opens as its TAR listing. Any other gzip file shows the file it holds, with a button to open it and a preview.
- A gzip stream that is damaged or cut short is analysed as far as it decompresses, and says so at `medium`.
- A TAR that is cut short, or has no end marker, says so at `medium`.

### Disk images

- A disk image is `medium` by itself: it bypasses Windows' Mark-of-the-Web protection.
- `high`: a program, a script or a macro-enabled document by its name, a Windows shortcut, an `autorun.inf`.
- `medium`: files whose names start with a dot.
- An image cut short, or whose file system cannot be read, says so at `medium`.

### Folder

Drop a folder, drop several files, or use **Open folder…**. Loupe shows them as one tree, like a ZIP.

| What | Severity |
|---|---|
| A right-to-left override character in a name | `high` |
| A double extension | `high` |
| Three or more programs or scripts | `medium` |
| Two or more archives | `low` |

## A ZIP as its readers see it

Programs that open a ZIP do not agree on what it holds. Loupe reads it as each of them does and analyses what any of them would show. The same goes for the formats built on ZIP: Office and OpenDocument files, JAR, MSIX / APPX, XPI.

| The file | What Loupe does |
|---|---|
| Cut short, or its list of entries (the central directory) is gone or broken | Rebuilds it from each entry's own header, as repair tools do: a damaged `.docm` still gets its macro analysis |
| Data before the archive: a launcher script, an image, junk | Shows the data as such and analyses the archive by its content |
| A ZIP appended to another format: a program, a PDF, a RAR, a disk image | Analyses the ZIP as a file inside |
| A second archive in the same file | Analyses both, and says which reader sees which |
| Entries the list leaves out, or a name given twice | Analyses the hidden entries and every copy |
| A second list of entries that only some readers use | Analyses the files it lists |
| An entry that a streaming reader, such as a mail gateway, reads as other bytes | Analyses that reading too |

- Most of these are detections at `medium`, and so are headers that disagree, overlapping entries and an entry with a second name.
- What ordinary tools write is a note: a self-extracting program in front, padding, a few stray bytes after the archive, the same file listed twice.
- A ZIP in which no reader finds a file is shown as a hex dump and says **Analysis incomplete**.

What only another reader shows is analysed as a file inside, under one of these names:

| Name | What it holds |
|---|---|
| `[the archive at byte N]` | An earlier archive in the same file |
| `[ZIP archive at byte N]` | A ZIP appended to another format |
| `[files the central directory does not list]` | Entries hidden from readers of the list |
| `[other copies of duplicated names]` | The copies a repeated name hides |
| `[files another central directory lists]` | What a second list of entries names |
| `[files as streaming readers read them]` | Entries as a streaming reader reads them |
| `[data before the archive]`, `[data after the archive]` | Bytes in front of the archive or after it |

## Limits

- Loupe caps how many entries it lists, how much it unpacks and how long it takes: see [Archive and codec limits](../security/archive-and-codec-limits.md) and [Parser limits](../security/parser-limits.md).
- At a limit the archive says **Analysis incomplete** and what was not read. Each file not reached says so on its row.
- How much that weighs in the verdict depends on the cause: see [What happens at a limit](../security/archive-and-codec-limits.md#what-happens-at-a-limit).
- A ZIP entry with an extreme compression ratio is left out of the listing, and a warning above it says so.
- A folder lists up to a fixed number of entries, and a note says when files were left out.
