# The contents scan's order

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

The [contents scan](contents-scan.md) has limits over the whole tree: 300 files, 192 MiB, 90 s. The order in which it reads decides what is analysed before one is spent. A file with fewer files inside than the limits reads the same whatever the order.

## Rules

`App._innerScanTree` reads the tree:

| Rule | How |
|---|---|
| Level by level | A container's members, then those of the containers among them, and so on |
| Code first | Entries with a `rank` are read lowest first; `findings.inner.items` keeps the list's order |
| Over-cap last | `overCap` members come after the rest of a level |
| Once each | A file is analysed once, at its own level, whatever waits for it |
| A container waits | Its item has its own verdict and `waiting`; `_innerFinish` completes it after its members |
| A limit spent below the top | The container says how many members were not analysed; they get no item, and its node counts them as skipped |

## A container that waits

Between its own analysis and its members' turn, a container keeps a hold (`InnerScan.HOLDS`), not its `findings`:

| Kept | Bounded by |
|---|---|
| Its report node without its members (`LoupeReport.captureOwn`) | The scan's report budget, as any node |
| What its verdict reads (`InnerScan.verdictKeep`) | 256 KiB of rated rows (`VERDICT_BYTES`), the most severe first |
| Rows its readers write on it while its members are read | Its `findings`, emptied in place (`InnerScan.sink`) |
| Its bytes | `INNER_MAX_BYTES`: the scan counted them when it read them |
| Its listing, while small | 8 MiB for one (`LIST_ONE_BYTES`), 64 MiB for all (`LIST_BYTES`), the largest let go first |

- A listing of 218 KiB or less (`LIST_BYTES` over 300 files) is never let go.
- A listing is weighed at 1 KiB an entry, plus what it keeps: `held`.
- A listing let go is listed again by its lister alone (`_innerRelist`), under the budgets its first listing read under.
- `_innerFinish` finishes the node (`LoupeReport.captureFinish`) and the verdict from the hold: the same node and verdict as from the whole `findings`.

## Which listers rank their members

| Lister | Order |
|---|---|
| ZIP, JAR, TAR, ISO | Their own list; read by `rank` (`InnerFiles.rankCode`): each member is read without decoding the ones before it |
| Browser extension, MSIX / APPX, npm, AutoIt, packed Python | Their list is in `InnerFiles.codeFirst` order, and read in it |
| 7z, cabinet | Their own list, read in it: their members are decoded from shared compressed streams |
| The rest | Their own list, read in it |
