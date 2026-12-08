# Limits of the readers on the page's thread

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Parser Limits, in 6 pages: [Parser limits](parser-limits.md) · [Contents scan, report and tools](scan-and-tool-limits.md) · [Archive and codec limits](archive-and-codec-limits.md) · [Limits on what is read from programs](program-reader-limits.md) · **Readers on the page's thread** · [Script evaluator limits](script-evaluator-limits.md)

The `.ppt`, binary property list, e-mail and `.reg` readers run on the page's thread, where no timer can stop them. A hostile file of a few kilobytes could freeze or crash the tab; their counts are their only bound.

| Constant | Value | What it bounds |
|---|---|---|
| `MAX_DEPTH` | 32 | Nesting of a property list's values and of an e-mail's MIME parts |
| `MAX_ENTRIES` | 10,000 | MIME parts of one e-mail read in full |
| `EML_MAX_MEMBERS` | 2,000 | Attachments of one e-mail listed for the contents scan |
| `INNER_MAX_BYTES` | 192 MiB | Attachment bytes decoded from one e-mail |
| `REG_MAX_LISTED` | 2,000 | Keys, values and warnings listed from one `.reg` file, each |
| `PLIST_TEXT_CHARS` | 4 Mi characters | Text written from a binary property list |
| `MAX_OBJECTS`, `MAX_EMBEDDING_BYTES` | 64; 32 MiB | Objects embedded in a `.ppt` read, and the size of one ([Parser limits](parser-limits.md)) |

## Presentations (`.ppt`)

- A record always moves the walk forward, so a lying length cannot loop it.
- A record that runs past the end of its stream is said (`medium`), and the view says where the text stops.
- Embedded objects are read up to 64, each inflated to at most 32 MiB and 64 MiB in all. Past that, **Analysis incomplete** says how many were not read (`medium`: they can hold macros).
- The view draws 10,000 text blocks.

## Property lists

- Counts and offsets are checked against the bytes that must hold them. A count that claims more is read as far as the bytes go (`medium`).
- References and offsets of any width from 1 to 8 bytes are read, as Apple's reader and Python's `plistlib` read them.
- An object named again by reference is counted each time, so a few hundred bytes cannot spell out billions of nodes.
- Every repeat is charged the text it writes, whatever its type: a string, a number, a date, data, or a dict's key.
- A key that is not a string is written as its value would be: data as a short preview. The tree view cuts a long key as it cuts a long value.
- References past the offset table, a top object past it, or no objects at all are damage, said once with a count (`medium`).
- The tree view draws 10,000 nodes.

## E-mail

- Nesting past 32 levels is not opened, and that is said.
- Past 10,000 parts, a part is read for its headers only: an attachment's name is still checked, its body is not read.
- An attachment past the 2,000 listed is still rated by its name, so a program behind 2,000 decoys still makes the message `high`.

## Registry files (`.reg`)

- Indicator places come from the parse, so 100,000 keys are read in linear time.
- Warnings are told apart before the cap. Past 2,000, the most severe are kept, and those not listed still count for the verdict.
- A long source uses the virtual text view.

## What happens at a limit

- Past a cap, **Analysis incomplete** says what was not read (`info`). Counts shown are the whole file's.
- A cap on what is listed never lowers the verdict.
