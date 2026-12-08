# Testing

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Which tests to run after a change, what each proves, and how to run it. [tests/README.md](../../tests/README.md) is the long form: the test API, how to write a test, Playwright.

```mermaid
flowchart LR
    src["Sources<br/>src/"] --> unit["Unit tests,<br/>fuzz replay"]
    src -- "build.py --test-api" --> tpage["Test page<br/>docs/index.test.html"]
    src -- "build.py --node" --> node["Node build<br/>dist/loupe-mcp.js"]
    src -- "build.py" --> page["Release page<br/>docs/index.html"]
    tpage --> e2e["End-to-end tests"]
    node --> ntests["The Node build's tests"]
    page --> csp["One end-to-end spec:<br/>csp-script-hash.spec.ts"]
```

## The layers

| Layer | What it proves | Command | Takes | Run it after |
|---|---|---|---|---|
| Gate tests (`scripts/test_*.py`) | Each gate catches what it should | `python make.py gate-tests` | Under half a minute | A change to a gate or a build script |
| Unit tests (`tests/unit/`) | Modules of `src/` behave, loaded into Node with no page, no DOM and no `App` | `python make.py test-unit` | About five minutes | Any change to `src/` |
| The Node build's tests (`tests/unit/node-*.test.js`) | `dist/loupe-mcp.js` gives the page's report for every fixture and keeps its MCP contract | Part of `test-unit` | Within that run | A change to `src/node/` or to a report |
| End to end, fixtures (`tests/e2e-fixtures/`) | Real files from `examples/`, loaded in the test page through `App._loadFile`, show what is recorded for them | `python make.py test-e2e` | Four to six minutes, UI specs included | A change to a renderer, a rule or the load path |
| End to end, UI (`tests/e2e-ui/`) | Every way in works (file picker, drag and drop, paste), and the views behave | Same command | Within that run | A change to the UI |
| Fuzz replay (`tests/fuzz/`) | No parser or decoder throws or hangs on its seed inputs and 20 seeded mutations of each | `python make.py fuzz-replay` | Under half a minute | A change to a parser or a decoder |
| Fuzz harness, opt-in ([runbook](../../tests/fuzz/README.md)) | The same targets hold under open-ended fuzzing with Jazzer.js | `python make.py fuzz` | A minute per target by default | By hand, when you set out to fuzz |
| Performance harness, opt-in ([runbook](../../tests/perf/README.md)) | Nothing: it reports how long the Timeline, or any file, takes to load | `python make.py perf` | Set by `--rows` and `--runs` | To measure a change's speed |

- **`python make.py test` runs every layer but the two opt-in harnesses**: the 24 gates, the test page, the Node build, the unit tests, fuzz replay, then the end-to-end tests. It stops at the first failure and takes about ten minutes.
- **The gates come first,** so a tree that fails `decoder-ioc` or `dispatch-sync` cannot pass its tests.
- **CI runs the same layers** on every pull request ([Continuous Integration](building-from-source.md#continuous-integration)).
- **Before pushing,** run `python make.py` ([Commands](building-from-source.md#commands)), and add `test-unit` and `test-e2e` for a change to a renderer or the load path.
- **The unit tests, fuzz replay and the end-to-end tests need Node 20 or later.**
- **The first end-to-end run and the first run of the fuzz harness also need `npm`.** They install Playwright and Jazzer.js into `dist/test-deps/`, and Playwright downloads Chromium into its own cache.

## Run part of a layer

```bash
node --test tests/unit/verdict.test.js                            # one unit file
node --test tests/unit/node-*.test.js                             # the Node build's tests
python scripts/run_tests_e2e.py tests/e2e-ui/workspace.spec.ts    # one spec
python scripts/run_tests_e2e.py --grep "phishing"                 # tests by name
python scripts/run_fuzz.py --replay --quick text/ioc-extract      # one fuzz target
python scripts/run_perf.py --rows 10000 --runs 1                  # a short Timeline measurement
python scripts/run_perf.py --mode file --files <path>             # how long one file takes to load
```

- `make.py` passes no arguments on to a runner: for one spec, one fuzz target or a harness option, call the script in `scripts/` yourself.
- Unit tests read `src/` directly and need no page. The Node build's tests need `python make.py node-build` first when you run them with `node --test`.
- The runners rebuild what is older than `src/`: `run_tests_e2e.py` the test page and the release page, `run_tests_unit.py` the Node build.

## The test build

- **`python make.py test-build`** (`scripts/build.py --test-api`) writes `docs/index.test.html`: the page plus the test API, `window.__loupeTest` (`src/app/app-test-api.js`). Git ignores it.
- **A release never holds the test API.** `build.py` and the `release-test-api` step fail a `docs/index.html` that contains `__LOUPE_TEST_API__` or `__loupeTest`.
- **The [reproducible build](../../SECURITY.md#reproducible-build) covers `docs/index.html` only.**

## One heavy job at a time

An end-to-end run, a fuzz run and a scan of a corpus each take hundreds of MB, and Chromium more.

1. **Run one heavy job at a time, in the foreground.** Never leave one in the background (`&`, `nohup`) while starting another: on a small machine the kernel kills the whole session.
2. **Cap a one-off Node script** with `node --max-old-space-size=1024`. The flag caps the JavaScript heap only, not buffers.
3. **Run a corpus scan, or any job on files you have not seen, in a memory-capped scope.** The kernel then kills that job, not the session.

```bash
systemd-run --user --scope -q -p MemoryMax=2G -p MemorySwapMax=0 <command>   # exit 137: it hit the cap
```

## Tests that measure time

These tests assert on measured time. A machine that is busy with another job can fail them with nothing wrong in the code: run the file again alone before you believe a failure. The files are in `tests/unit/` unless a path is given.

| Test | What it times |
|---|---|
| `regex-linear.test.js` | How the time of every regex in `src/` and the YARA rules grows on long runs ([Regular expressions on file text](footguns-and-tripwires.md#regular-expressions-on-file-text)). About a minute and a half. |
| `hostile-runs.test.js` | How the time of the whole decoder pass grows on the same kind of runs |
| `script-eval*.test.js`, `ps-eval.test.js` | Hostile scripts against a limit of a few seconds |
| `autoit-hostile.test.js`, `codecs-hostile.test.js`, `codecs-cost.test.js`, `base64-hex-perf.test.js`, `yara-rules-perf.test.js` | Hostile input against a fixed time bound, set generously |
| `tests/e2e-ui/autoit-hostile.spec.ts` | How long the page takes to load hostile compiled AutoIt scripts |

- **The script evaluators stop on a clock of their own** (`PARSER_LIMITS.SCRIPT_EVAL_MS`). On a starved machine an evaluation ends early, and a test of what it resolves fails too.
- **Every end-to-end test has a time limit,** and on a busy machine a slow load can run into it.

## Recorded files

Some tests compare a run with a file recorded from an earlier one. When a change is meant to alter what is recorded, record again and read the diff: every changed line should follow from the change.

| File | Holds | Record again with |
|---|---|---|
| `tests/e2e-fixtures/expected.jsonl` | What each file under `examples/` shows: format, exact verdict, YARA rules, indicator types | Lines 1 and 2 below |
| `tests/fixtures/node-parity.jsonl` | A digest of each fixture's report, which the page and the Node build must both give ([The parity rule](node-build.md#the-parity-rule)) | Line 3 below |
| `scripts/dispatch-manifest.toml` | Each renderer's id, class, file and size cap, which the `dispatch-sync` gate compares with `src/` | `python scripts/gen_dispatch_manifest.py` |
| `tests/deobf-depth/floor.json` | The counts `tests/unit/deobf-depth.test.js` must not drop below; record them after a decoder improves | `node scripts/misc/deobf_depth.js --write-floor` |

```bash
LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/corpus.spec.ts
python scripts/gen_expected.py
LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/node-parity.spec.ts
git diff tests/e2e-fixtures/expected.jsonl tests/fixtures/node-parity.jsonl
```

- **Record `expected.jsonl` first:** the parity baseline takes its list of fixtures from it. A new fixture needs both.
- **The .NET and Python readers** are held to reference files too; [tests/README.md](../../tests/README.md) says how each is recorded.

## Script evaluator tests

What to run after a change to a [script evaluator](script-evaluators.md). The unit cases run with `python make.py test-unit`; the rest are run by hand, each as `node scripts/misc/<script>`.

| Run | What it proves |
|---|---|
| `tests/unit/script-eval*.test.js`, `ps-eval.test.js` | What each evaluator resolves and leaves as written, when a finding is made, and that hostile scripts stay inside the budget |
| `script_eval_counts.js list.txt` | Nothing: it counts, over a list of files, the statements the JavaScript parser dropped and the calls not followed |
| `js_eval_fuzz.js` | JavaScript against Node on random programs: a value the evaluator gives must be Node's |
| `ps_eval_fuzz.js` | PowerShell against pwsh 7 the same way, where 5.1 and 7 agree; it does nothing without pwsh |
| `hostile_scripts.js --all` | Each hostile case in a process of its own, under a memory cap, with its time and peak memory |
| `deobf_depth.js` | How many obfuscated samples each decoder brings back to their payload ([tests/deobf-depth/README.md](../../tests/deobf-depth/README.md)); `tests/unit/deobf-depth.test.js` holds its floor |

- **Both fuzzers report values resolved against values compared:** a grammar whose programs come back unknown checks little. Their headers list the options (`--ext`, `--arms`, `--vs <tree>`).
- **Before changing a decoder's gate,** also run the Node build over benign scripts and documents and compare with `main` (`node dist/loupe-mcp.js analyse FILE`).
