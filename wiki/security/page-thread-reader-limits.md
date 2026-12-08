# Limits of the readers on the page's thread

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 6 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · [Archive and codec limits](archive-and-codec-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · **Readers on the page's thread** · [Script evaluator limits](script-evaluator-limits.md)

The `.ppt`, binary property list, e-mail and `.reg` readers run on the page's thread, where no timer can stop them. A hostile file of a few kilobytes could freeze or crash the tab; their counts are their only bound.

Each count is of work done, so padding that costs nothing cannot spend it.

| Constant | Value | What it bounds |
|---|---|---|
| `EML_SCAN_CHARS` | 160 Mi characters, or 4 times the message | Characters one e-mail's MIME walk scans |
| `EML_MAX_MEMBERS` | 2,000 | Attachments that hold bytes listed for the contents scan, and as many with no bytes |
| `INNER_MAX_BYTES` | 192 MiB | Attachment bytes decoded from one e-mail |
| `REG_MAX_LISTED` | 2,000 | Keys, values and warnings listed from one `.reg` file, each |
| `PLIST_REPEAT_NODES`, `PLIST_REPEAT_CHARS` | 4 Mi nodes; 32 Mi characters | What objects named again by reference add to a property list |
| `PLIST_TEXT_CHARS` | 4 Mi characters | Text written from a binary property list |
| `MAX_DEPTH` | 32 | Nesting of a property list's values |
| `MAX_OBJECTS`, `MAX_EMBEDDING_BYTES` | 64; 32 MiB | Compound files embedded in a `.ppt` read, and the size of one ([Parser limits](parser-limits.md)) |
| `PPT_INFLATE_BUDGET` | 128 MiB | Bytes a `.ppt`'s embedded objects inflate to, in all |
| `PPT_MAX_LOOKS`, `PPT_MAX_INFLATES` | 1,000,000; 65,536 | Compressed objects of a `.ppt` looked at, and inflated |

## Presentations (`.ppt`)

- A record always moves the walk forward, so a lying length cannot loop it.
- A record that runs past the end of its stream is said (`info`), and the view says where the text stops.
- An embedded object is looked at by its first bytes. One that is not a compound file costs nothing.
- A compound file is inflated to at most 32 MiB, and all of them to 128 MiB. Past a limit, **Analysis incomplete** says how many were not read (`medium`: they can hold macros).
- The view draws 10,000 text blocks.

## Property lists

- Counts and offsets are checked against the bytes that must hold them. A count that claims more is read as far as the bytes go (`medium`).
- References and offsets of any width from 1 to 8 bytes are read, as Apple's reader and Python's `plistlib` read them.
- An object named again by reference is counted each time, so a few hundred bytes cannot spell out billions of nodes.
- Every repeat is charged the text it writes, whatever its type: a string, a number, a date, data, or a dict's key.
- A key that is not a string is written as its value would be: data as a short preview. The tree view cuts a long key as it cuts a long value.
- References past the offset table, a top object past it, or no objects at all are damage, said once with a count (`medium`).
- The tree view draws 10,000 nodes. A launch agent's card and warnings list 1,000 environment variables, then say how many more.
- A key that many entries name gives one warning.

## E-mail

- Every part is read, however many there are and however deep they nest.
- Each level of nesting scans its part again. Past 160 Mi characters (or 4 times the message), a nested part is not read, and that is said (`medium`).
- Every attachment is checked by its name, and a `winmail.dat` by the names inside it, whether it is listed or not.
- Attachments with no bytes are listed on a count of their own, so they never push out one that holds bytes.

## Registry files (`.reg`)

- Indicator places come from the parse, so 100,000 keys are read in linear time.
- Warnings are told apart before the cap. Past 2,000, the most severe are kept, and those not listed still count for the verdict.
- A long source uses the virtual text view.

## What happens at a limit

- Past a cap, **Analysis incomplete** says what was not read (`info`). Counts shown are the whole file's.
- A cap on what is listed never lowers the verdict.
