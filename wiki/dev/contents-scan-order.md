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
- A stop keeps what waits, within a room for the tab's stopped scans: [What a stopped scan keeps](#what-a-stopped-scan-keeps).

## What a stopped scan keeps

| A stopped scan | Keeps |
|---|---|
| Its finished items | Always, on its container's `findings.inner` |
| Copies of files waiting for their level | Only within `INNER_STOPPED_WAIT_BYTES`, for all the tab's stopped scans together (`_innerPark`) |
| Over that room | Nothing waits: it lets its copies go and is marked to start again (`_innerLetGo`) |
| Its container closed | Nothing: its copies go the next time a view is shown (`_innerPrune`) |

- A newer stop that fits takes the room from the scans stopped longest ago.
- A scan that kept its copies resumes from them. The file whose turn the stop cut short is analysed again, with the counts, budgets and over-cap clock set back.
- That file's read is given back to the load's budgets too, and its reader lets go of what the read left it, so reading it again is charged the decoding it does, never less.
- A scan marked to start again runs as a fresh scan from its container's listing when it is next started (`_innerScanAgain`). Its old rows are cleared when its view is painted, and new ones are painted as it makes them.
- Before it starts, what the thrown-away run's reads charged to the load's budgets is given back: the archive budget's bytes and entries, the decode budget and the clock it keeps (`InnerFiles.account`). It reads under the budgets an undisturbed scan has, however often it starts again.
- Each read is counted through a lane of the budget (`lane()`), which counts only what the budget took. Nothing another run, a drill-down's own scan or another load charged is given back, nor anything charged before a reset.
- For each analysis the scan puts loans of its budgets on the App (`loan()`), never the budgets. A file opened or drilled into meanwhile cuts them (`_innerLoansEnd`): it gets budgets of its own, and the file under analysis is analysed again.
- The scan lends only if no load has started since it last passed its gate. A file opened while it reads the next file to analyse finds no loan; that analysis is not started and is done again, as if cut (`_innerLend`).
- No loan is on the App while a load is pending: from the call of `_loadFile` until it settles, however it ends (`_innerLoadStart`). The gate waits until none is, and the lend refuses meanwhile.
- Either way, a file left and come back to ends with the result of an undisturbed scan.
- The load's two budgets are objects of each top-level load, never reset in place: a hidden workspace view keeps its own, and they are on the App again when it is shown (`_loadBudgetsHold`). What another file's load and scan charge reaches none of the first file's reads.
- The exception is a load still pending when another file is opened or switched to: its readers take the budgets off the App as they list, so what they read from then on is charged to the file shown.
- A file whose view is hidden before its load has settled keeps no view: it is loaded again when shown, so a reader of its load that ran after the newer load started holds nothing of the newer one's.
- The time a scan waits at its gate for a load is not counted on its clock (`INNER_TIME_MS`).
- A stopped run still finishing a file starts no worker job, and a new run of the same scan waits for it (`InnerScan.RUNS`).

## Which listers rank their members

| Lister | Order |
|---|---|
| ZIP, JAR, TAR, ISO | Their own list; read by `rank` (`InnerFiles.rankCode`): each member is read without decoding the ones before it |
| Browser extension, MSIX / APPX, npm, AutoIt, packed Python | Their list is in `InnerFiles.codeFirst` order, and read in it |
| 7z, cabinet | Their own list, read in it: their members are decoded from shared compressed streams |
| The rest | Their own list, read in it |
