# Workers and the YARA cost model

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Work that would freeze the page runs in a worker, a background thread. This page says where each YARA scan runs and what bounds it, and gives the rules for a job that runs in a worker.

## YARA cost model

| Scan | Starts when | Channel | Without a worker | What bounds it |
|---|---|---|---|---|
| Auto-YARA | A file opens in the analyser (`_loadFile`) | `yara` | Main thread | In a worker, its deadline. On the main thread, a file over `SYNC_YARA_FALLBACK_MAX_BYTES` is skipped, with a note. |
| Contents scan | The scan reaches a file inside | `yaraInner` | Main thread | `PARSER_LIMITS.INNER_*`, the deadline, and the same size cap on the main thread |
| Decoded payloads | The decoder pass found payloads | `yaraDecoded` | Skipped | Payloads of 16 B to 256 KiB, at most 256 per file; skipped after **🔍 Decode selection** |
| Reassembled script | The decoded pieces were stitched into one script | `yaraDecoded` | Skipped | One payload: the stitched script |
| **Run scan** in the YARA dialog | The user clicks it | `yara` | Main thread | No size cap |

- **Code:** `src/app/app-yara.js` (auto-YARA, the dialog), `src/app/app-inner-scan.js` (contents scan), `src/decoded-yara-filter.js` and `src/encoded-reassembler.js` (the two decoded passes).
- **When auto-YARA runs:** `_autoYaraScan` runs after the sidebar is painted. With 4 cores or more, `_autoYaraPrefetch` starts the worker right after the renderer, and `_autoYaraScan` takes over its result.
- **The decoded passes** run only rules whose `applies_to` names `decoded-payload`: see [Decoded-payload YARA gate](encoded-content-pipeline.md#decoded-payload-yara-gate) and [Reassembled-script pipeline](encoded-content-pipeline.md#reassembled-script-pipeline). In the contents scan they use `yaraDecodedInner`.
- **A decoded pass that fails or reaches its deadline** is skipped, and nothing records it: `_workerTimedOut` is not called.
- **Validate** and a rule upload only parse the rules, on the main thread (`YaraEngine.validate`). They scan no file.
- The deadline and the size cap have their values on [Parser limits › Time](../security/parser-limits.md#time).

### Inside one scan

`YaraEngine.scan` is in `src/yara-engine.js`.

- **`_findString` is the reference** for what a string matches, and it runs the regexes.
- **The literal prefilter must return what `_findString` returns.** It finds text strings, and hex strings with a fixed byte, in one pass over the buffer (`_literalPrefilter`, `_runPrefilter`). `tests/unit/yara-prefilter.test.js` compares the two on every bundled string: keep it passing when you change either.
- **`_regexAtom` returns only a literal that every match of a regex contains.** A regex whose literal is not in the buffer is not run. `tests/unit/yara-regex-atom.test.js` checks it on every match the bundled regexes find in `examples/`.

The budgets of one string, in `_findString`:

| Constant | Value | What it caps |
|---|---|---|
| `MAX` | 1,000 | Matches kept for one string |
| `MAX_REGEX_ITERS` | 10,000 | `exec` calls of one regex string |
| `TIME_BUDGET_MS` | 250 ms | Time one regex string gets |

- Pass `{ errors: [] }` to `YaraEngine.scan` to learn which strings failed. Each entry is `{ ruleName, stringId, reason, message }`, where `reason` is `invalid-regex`, `iter-cap`, `time-cap` or `exec-error`.
- The worker returns that list as `scanErrors`. The YARA dialog shows it in a banner after **Run scan**.

## Worker subsystem

`WorkerManager` (`src/worker-manager.js`) starts every worker, from a `blob:` URL: the [CSP](../security/content-security-policy.md) allows `worker-src blob:` only. A worker script is `src/workers/<name>.worker.js`. `scripts/build.py` inlines it, with the files it needs, as one string constant: its bundle.

```mermaid
flowchart LR
    call["A caller starts a job<br/>WorkerManager.run*"] --> can["Can a worker start?"]
    can -- no --> unavail["workers-unavailable<br/>main thread, or skip"]
    can -- yes --> job["The job runs<br/>in a worker"]
    job -- done --> use["The result is used"]
    job -- "a newer job, or a cancel" --> sup["superseded<br/>return silently"]
    job -- "deadline reached" --> late["Worker terminated<br/>_workerTimedOut<br/>no fallback"]
    job -- "the worker fails" --> err["Fall back,<br/>or report"]
```

### Channels

A channel runs one job at a time. A new job on a channel cancels the one running there.

| Channels | Started by | What runs | Deadline | Kept alive |
|---|---|---|---|---|
| `yara`, `yaraInner` | `runYara` | A YARA scan of one buffer (`yara.worker.js`) | `WORKER_TIMEOUT_MS` | Yes |
| `yaraDecoded`, `yaraDecodedInner` | `runDecodedYara` | YARA over a file's decoded payloads, as one job (`yara.worker.js`) | `WORKER_TIMEOUT_MS` | Yes |
| `encoded`, `encodedInner`, `encodedScratch` | `runEncoded` | The decoder pass, `EncodedContentDetector.scan()` (`encoded.worker.js`) | `ENCODED_WORKER_TIMEOUT_MS` | Yes |
| `iocExtract`, `iocExtractInner` | `runIocExtract` | The indicator sweep of a text over 256 KiB (`ioc-extract.worker.js`) | `WORKER_TIMEOUT_MS` | No |
| `hash` | `runHash` | Hashes of a buffer of 4 MiB or more (`hash.worker.js`) | `WORKER_TIMEOUT_MS` | No |
| `timeline` | `runTimeline` | The parse of a CSV, TSV, log, EVTX, SQLite or PCAP file for a Timeline (`timeline.worker.js`) | `WORKER_TIMEOUT_MS`, longer for a large file | No |

- **Whose channel:** the `…Inner` channels are the [contents scan](contents-scan.md)'s and `encodedScratch` is the scratchpad's. Their jobs and the shown file's never cancel each other.
- **A file that opens in the analyser** cancels the jobs of the file shown before it: `_loadFile` calls `cancelYara`, `cancelEncoded`, `cancelIocExtract`, `cancelHash` and `cancelTimeline`.
- **Hashes** go through `fileDigests` and `rangeSha256` (`src/hashes.js`), which queue their jobs so that one hash does not cancel another.
- **Deadlines** are in `PARSER_LIMITS` (`src/constants.js`). At its deadline a worker is terminated, even in the middle of a loop.
- **Kept alive:** the worker of a job that reported `done` waits for the channel's next job, and is terminated after 30 s idle (`IDLE_MS`). A job that is cancelled, fails or times out terminates its worker.
- **pdf.js starts no worker.** `LoupeLazy.ensure('pdf')` (`src/lazy-vendors.js`) loads its worker code as a page script, so pdf.js runs on the main thread.
- **[Node build](node-build.md):** only the decoder bundle gets a thread of its own (`src/node/realm.js`), so its deadline can stop it there too.
- **Timing:** `WorkerManager.stats()` says, per channel, whether a worker is busy and how long its last job took. `scripts/run_perf.py --mode file` reports it.

### Rules for a job in a worker

1. **Start a worker only through `WorkerManager`.** A `new Worker(` outside `src/worker-manager.js` and `src/workers/*.worker.js` fails the `worker-spawn` [gate](gates.md). A new job is a `run*` function there, over `_runWorkerJob`, with a channel in `_channels`.
2. **Expect that no worker can start.** Some browsers refuse `Worker(blob:)` (Firefox on `file://`). `WorkerManager` wraps `new Worker` in try/catch, and `run*` rejects with `Error('workers-unavailable')`. The caller then does the job on the main thread, or skips it where that would freeze the page.
3. **Never fall back after a timeout** (`err._watchdogTimeout`): the job is too slow for this file and would freeze the page. Call `this._workerTimedOut(findings, err, what)` (`src/app/app-load.js`), which records the pass that did not finish with `analysisIncomplete`.
4. **Return silently on `Error('superseded')`.** A newer job or a cancel replaced this one: no fallback, no error shown.
5. **A transferred buffer belongs to the worker.** The main thread loses it. Send `buffer.slice(0)` when the bytes are needed afterwards, or read the `File` again.
6. **A worker sees only the files of its bundle**, listed in `WORKER_BUNDLES` (`scripts/build/js_sources.py`). `python3 make.py lint` fails when one of them uses a name the bundle does not define.
7. **A shim (`src/workers/*-worker-shim.js`) holds copies of the constants and helpers its worker needs.** The `parity` and `shim-codegen` gates fail when a copy differs from its original; `python3 scripts/gen_worker_shims.py --write` rewrites the generated blocks.
8. **A kept-alive worker carries no state from one message to the next.** The one exception is the YARA worker's parsed rules, keyed on the rule source.
9. **Model a new worker on `src/workers/yara.worker.js`**, the reference.

One caller does not keep rule 3: `src/hashes.js`. After any worker error except `superseded`, a timeout included, `fileDigests` and `rangeSha256` hash the same bytes on the main thread.
