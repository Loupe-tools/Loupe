# Workers and the YARA cost model

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

## YARA cost model

| Path | Trigger | Thread | Gating |
|---|---|---|---|
| Auto-YARA | Every `_loadFile` | Worker (`yara` channel); main fallback | Worker unbounded; fallback skipped above `SYNC_YARA_FALLBACK_MAX_BYTES` (32 MiB). With ≥4 cores the worker starts right after rendering (`_autoYaraPrefetch`) and `_autoYaraScan` applies the results after the sidebar paint. |
| Decoded-payload gate | After `runEncoded` finds payloads | Worker (`yaraDecoded` channel; skip if unavailable) | Default mode only; `applies_to ⊇ decoded-payload`; payload `[16 B, 256 KiB]`, ≤256/file. |
| Contents scan | Each file inside a shown container | Worker (`yaraInner` channel, kept alive between files so the bundle compiles and the rules parse once); main fallback | `PARSER_LIMITS.INNER_*`; fallback skipped above `SYNC_YARA_FALLBACK_MAX_BYTES`. |
| Manual scan tab | User opens YARA tab | Worker; main fallback | Unrestricted. |
| Rules editor preview | User edits dialog | Main, sync | Unrestricted. |

**Literal prefilter.** `YaraEngine.scan` finds every text string (any
modifiers) and every hex string with a fixed byte in one Aho-Corasick
pass over the buffer (`_literalPrefilter` / `_runPrefilter`): each
contributes an atom of up to 12 case-folded bytes, and every atom hit is
verified with `_findString`'s exact semantics. `_findString` remains the
reference and handles regexes and the literals with no usable atom.
`tests/unit/yara-prefilter.test.js` holds the two equal on every bundled
string; keep it passing when you touch either side. Regex strings get a
presence gate: `_regexAtom` extracts a literal every match must contain,
and a regex whose atom never occurs isn't run (it can't match).
`tests/unit/yara-regex-atom.test.js` checks the extractor against every
match the bundled regexes find in `examples/`.

**Per-string regex budgets** (`_findString`): `MAX = 1 000` retained
matches, `MAX_REGEX_ITERS = 10 000`, `TIME_BUDGET_MS = 250` (sampled
every 256 iters). `RegExp`s memoise on the rule; failures null the
slot. `YaraEngine.scan` accepts a `{errors: []}` sink; per-string
failures append `{ruleName, stringId, reason, message}`
(`reason ∈ {invalid-regex, iter-cap, time-cap, exec-error}`). Worker
forwards as `done.scanErrors` → manual-scan banner.

## Worker subsystem

Workers spawn from inline `blob:` URLs (CSP `worker-src blob:`).
Modules live in `src/workers/<name>.worker.js`, inlined as string
constants by `scripts/build.py`. `src/worker-manager.js` is the only
sanctioned spawner outside `src/workers/`. Every spawn site
try/catches `new Worker(blob:)` (Firefox at `file://` denies it); on
probe failure the spawner caches "workers unavailable" and falls back
to a sync main-thread path. Buffers transfer as `ArrayBuffer` (worker
takes ownership). Each load bumps a cancellation token; stale
`onmessage` from a terminated worker drops silently. `run*` brackets
calls with `WORKER_TIMEOUT_MS` (5 min; Timeline 30 min; the decoder pass
`ENCODED_WORKER_TIMEOUT_MS`, 1 min); on expiry `terminate()`
real-preempts the JS engine. A caller falls back to the main thread
when workers are unavailable or the worker failed, **never after a
timeout** (`err._watchdogTimeout`): the job is too slow for this file
and would freeze the page. It calls `App._workerTimedOut(findings, err,
what)`, which records the pass that did not finish with
`analysisIncomplete`. The Node build runs the decoder bundle in a
`worker_threads` thread (`src/node/realm.js`, `threads` from
`main.js`), so its deadline stops it there too.

**Keep-alive.** Starting a worker compiles its bundle and, for YARA,
parses the rules: about 100 ms per job on two cores, and every opened
file runs a decoder job and a YARA job. The YARA and decoder channels
(`yara`, `yaraDecoded`, `encoded`, and the contents scan's `yaraInner` /
`encodedInner`) therefore keep the worker of a job that reported `done`
and give it the channel's next job. A job that is cancelled, fails or
times out still terminates its worker, a kept worker is terminated
after 30 s idle, and a cancel with nothing in flight leaves it alone.
So a worker script on one of these channels **must not carry state
from one message to the next** (the YARA worker's parsed-rules cache,
keyed on the rule source, is the one exception).

| Worker | Spawner | Purpose |
|---|---|---|
| `yara.worker.js` | `runYara` (`yara` channel) / `runDecodedYara` (`yaraDecoded`) | Auto + manual scan; decoded-payload second pass on its own channel so the two run side by side. |
| `timeline.worker.js` | `runTimeline` | Off-thread parser for CSV / TSV / EVTX / SQLite / logs, for the first mount and for merges (`_timelineParseInWorker`). CSV goes through `CsvByteParser` straight into RowStore chunks. |
| `encoded.worker.js` | `runEncoded` | Off-thread `EncodedContentDetector.scan()`. |
| `ioc-extract.worker.js` | `runIocExtract` | IOC mass-extract for analysis text over 256 KB. |
| `hash.worker.js` | `runHash` | File MD5 / SHA-1 / SHA-256 and the overlay SHA-256 for buffers of 4 MB+ (`fileDigests` / `rangeSha256` in `hashes.js`, queued one job at a time). |
| `vendor/pdf.worker.js` | `pdfjsLib` | PDF page rendering. |

YARA worker is the canonical reference for new workers.
`WorkerManager.stats()` reports per channel whether a worker is busy and
how long its last job took; `run_perf.py --mode file` prints it.
