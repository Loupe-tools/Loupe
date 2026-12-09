# The contents scan's order

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The [contents scan](contents-scan.md) has limits over the whole tree: 300 files, 192 MiB, 90 s. The order in which it reads decides what is analysed before one is spent. A file with fewer files inside than the limits reads the same whatever the order.

## Rules

`App._innerScanTree` reads the tree:

| Rule | How |
|---|---|
| Level by level | A container's members, then those of the containers among them, in the order those were analysed, and so on |
| Code first | Entries with a `rank` are read lowest first; `findings.inner.items` keeps the list's order |
| Over-cap last | `overCap` members are read after the rest of their container |
| Once each | A file is analysed once, at its own level, and each member is read once |
| Read in its container's turn | A nested container's members are read right after its own analysis (`_innerReadAhead`), while its readers are live |
| A container waits | Its item has its own verdict and `waiting`; `_innerFinish` completes it after its members |
| A limit spent below the top | The container says how many members were not analysed; they get no item, and its node counts them as skipped |

## How a container's files wait

What waits is bytes, never a listing. In a nested container's turn its members are read as copies the scan owns, as far as the scan's files and bytes allow after everything already waiting. Then its `findings`, its readers and its bytes are let go, and a hold (`InnerScan.HOLDS`) keeps:

| Kept | Bounded by |
|---|---|
| Copies of its members, until their level (`queue`) | The scan's 300 files and 192 MiB: each is counted when it is read |
| Its verdict's own part (`Verdict.part`) | Eight rows of each kind and a count per severity |
| Its report node without its members (`LoupeReport.captureOwn`) | The scan's report budget, as any node |
| The size and SHA-256 of each container above (`chain`) | Its depth: a member with the same bytes is not analysed again |

- `Verdict.compute` is `Verdict.finish(Verdict.part(findings), items)`: a container finished from its part has the verdict its whole `findings` give, the driver count included.
- `_innerFinish` finishes the node with `LoupeReport.captureFinish`: the node `capture` makes of the whole `findings`.
- A copy is never a view into a larger buffer: `InnerScan.own` copies what a reader gives.
- The opened file keeps its listing: its view opens members through it, and its own members are read one by one in their turn.
- The opened file's own members come before every copy. Reading one past a limit lets the latest copies go (`_innerEvict`), and their container says they were not analysed.
- A stop keeps what waits. The file whose turn it cut short is analysed again on resume, with the scan's counts and budgets set back to before it.

## Which listers rank their members

| Lister | Order |
|---|---|
| ZIP, JAR, TAR, ISO | Their own list; read by `rank` (`InnerFiles.rankCode`): each member is read without decoding the ones before it |
| Browser extension, MSIX / APPX, npm, AutoIt, packed Python | Their list is in `InnerFiles.codeFirst` order, and read in it |
| 7z, cabinet | Their own list, read in it: their members are decoded from shared compressed streams |
| The rest | Their own list, read in it |
