# Contributing to Loupe

> Developer guide.
> - End-user docs: [README.md](README.md)
> - Format / capability reference: [FEATURES.md](FEATURES.md)
> - Threat model & vulnerability reporting: [SECURITY.md](SECURITY.md)

---

This file is the index of the developer guide. Each area below has a line or two here and an entry for each of its sections, under the section's name, that links to its page under [`wiki/dev/`](wiki/README.md). A reference such as `CONTRIBUTING.md § Render-epoch contract` names an entry of this index.

## Footguns Cheat-Sheet

[Footguns cheat-sheet](wiki/dev/footguns-cheat-sheet.md): the rules every change must keep, each enforced by a build gate or paid for at run time. Read it before opening a PR.

## Building from Source

[Building from source](wiki/dev/building-from-source.md): `python make.py` (Python 3.8+, standard library only) runs the gates, builds `docs/index.html` and `dist/loupe-mcp.js`, and checks the result. The page lists the steps and says what CI and a release run.

- [Determinism & `SOURCE_DATE_EPOCH`](wiki/dev/building-from-source.md#determinism--source_date_epoch)
- [Continuous Integration](wiki/dev/building-from-source.md#continuous-integration)
- [Gates and build steps](wiki/dev/gates.md): what each step of `python make.py` checks

## Testing

[Testing](wiki/dev/testing.md): unit tests, Playwright end-to-end tests, fuzz replay and the gate tests; how to run each, and what the test build is.

## Architecture & Signal Chain

How a file travels from drop to sidebar, and the machinery around that path. Start with [Architecture & signal chain](wiki/dev/architecture.md).

- [The parts](wiki/dev/architecture.md#the-parts)
- [Signal chain (ingress → render → sidebar)](wiki/dev/architecture.md#signal-chain-ingress--render--sidebar)
- [UI design system](wiki/dev/architecture.md#ui-design-system)
- [Workspace](wiki/dev/workspace-and-scratchpad.md#workspace)
- [Scratchpad](wiki/dev/workspace-and-scratchpad.md#scratchpad)
- [Render-epoch contract](wiki/dev/architecture.md#render-epoch-contract)
- [IOC entry shape](wiki/dev/ioc-conventions.md#ioc-entry-shape)
- [Drill-down: the `open-inner-file` event protocol](wiki/dev/architecture.md#drill-down-the-open-inner-file-event-protocol)
- [The contents scan](wiki/dev/contents-scan.md)
- [The contents scan's order](wiki/dev/contents-scan-order.md)
- [The report](wiki/dev/report-and-summary.md#the-report)
- [The Summary](wiki/dev/report-and-summary.md#the-summary)
- [Report facts](wiki/dev/report-facts.md)
- [The Node build (MCP server)](wiki/dev/node-build.md)
- [YARA cost model](wiki/dev/workers-and-yara.md#yara-cost-model)
- [Worker subsystem](wiki/dev/workers-and-yara.md#worker-subsystem)
- [Encoded-content recursion](wiki/dev/encoded-content-pipeline.md#encoded-content-recursion)
- [JS string-array obfuscation resolver](wiki/dev/encoded-content-pipeline.md#js-string-array-obfuscation-resolver)
- [Script evaluators (VBScript / VBA, JScript, PowerShell, cmd.exe)](wiki/dev/script-evaluators.md)
- [Script finders and native binaries](wiki/dev/encoded-content-pipeline.md#script-finders-and-native-binaries)
- [Decoded-payload YARA gate](wiki/dev/encoded-content-pipeline.md#decoded-payload-yara-gate)
- [Reassembled-script pipeline](wiki/dev/encoded-content-pipeline.md#reassembled-script-pipeline)
- [Iframe sandbox helper](wiki/dev/architecture.md#iframe-sandbox-helper)

## Renderer Contract

[Renderer contract](wiki/dev/renderer-contract.md): what a renderer returns and may touch. How a file is rated is on [Risk tier calibration](wiki/dev/risk-tier-calibration.md) and [Risk tiers by format](wiki/dev/risk-tiers-by-format.md); how indicators are emitted is on [IOC conventions](wiki/dev/ioc-conventions.md).

- [The five rules](wiki/dev/renderer-contract.md#the-five-rules)
- [Click-to-highlight hooks](wiki/dev/renderer-contract.md#click-to-highlight-hooks)
- [Risk Tier Calibration](wiki/dev/risk-tier-calibration.md) (continued: [Risk tiers by format](wiki/dev/risk-tiers-by-format.md), [Program readers](wiki/dev/program-readers.md))
- [IOC Push Helpers & Checklist](wiki/dev/ioc-conventions.md#ioc-push-helpers--checklist)
- [HOSTNAME vs DOMAIN — IOC taxonomy](wiki/dev/ioc-conventions.md#hostname-vs-domain--ioc-taxonomy)
- [Encoded-content IOC merge](wiki/dev/ioc-conventions.md#encoded-content-ioc-merge)
- [Native-binary capability rolls and the `binaryClass` gate](wiki/dev/renderer-contract.md#native-binary-capability-rolls-and-the-binaryclass-gate)
- [Nicelist tagging — read tags, don't recompute](wiki/dev/ioc-conventions.md#nicelist-tagging--read-tags-dont-recompute)
- [RowStore container contract](wiki/dev/rowstore-and-folder-roots.md#rowstore-container-contract)
- [Renderer registry](wiki/dev/renderer-contract.md#renderer-registry)
- [Synthetic file roots (`FolderFile`)](wiki/dev/rowstore-and-folder-roots.md#synthetic-file-roots-folderfile)

## Footguns & Tripwires

[Footguns & tripwires](wiki/dev/footguns-and-tripwires.md): what still builds and then misbehaves: load order, regular expressions, renderer conventions, build determinism.

- [Build artefacts & source of truth](wiki/dev/footguns-and-tripwires.md#build-artefacts--source-of-truth)
- [Regex Safety](wiki/dev/footguns-and-tripwires.md#regex-safety)
- [Regular expressions on file text](wiki/dev/footguns-and-tripwires.md#regular-expressions-on-file-text)
- [Renderer conventions](wiki/dev/footguns-and-tripwires.md#renderer-conventions)
- [Determinism (`scripts/build.py` and anything it calls)](wiki/dev/footguns-and-tripwires.md#determinism-scriptsbuildpy-and-anything-it-calls)

## Persistence Keys

[Persistence keys](wiki/dev/persistence-keys.md): every `localStorage` key (all start with `loupe_`) and the one IndexedDB store.

- [IndexedDB Stores](wiki/dev/persistence-keys.md#indexeddb-stores)

## Adding things

[Adding things](wiki/dev/adding-things.md): short recipes, one per kind of change.

- [File-format renderer](wiki/dev/adding-things.md#file-format-renderer)
- [YARA rule](wiki/dev/adding-things.md#yara-rule)
- [Scratchpad operation](wiki/dev/adding-things.md#scratchpad-operation)
- [Export format](wiki/dev/adding-things.md#export-format)
- [Theme](wiki/dev/adding-things.md#theme)
- [Vendored library (new or upgrade)](wiki/dev/adding-things.md#vendored-library-new-or-upgrade)
- [Security-relevant default (CSP / parser limits / sandbox flags)](wiki/dev/adding-things.md#security-relevant-default-csp--parser-limits--sandbox-flags)

## Writing docs

[Writing docs](wiki/dev/writing-docs.md): how to write a page of the wiki so that a person can read it, and the limits the `doc-size` gate enforces.

## How to Contribute

Fork → edit `src/` → `python make.py` → smoke-test the rebuilt
`docs/index.html` → stage `src/` edits only → PR. YARA rules, new
parsers, and build improvements are especially
welcome. Vanilla JS by design (no frameworks, no bundlers beyond
`scripts/build.py`) to keep the bundle auditable.
