# Risk Tier Calibration

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 3 pages: **Risk tier calibration** · [Risk tiers by format](risk-tiers-by-format.md) · [Program readers](program-readers.md)

How a file's verdict is worked out, and what an analyser may and may not do about it. The second page has the rules of each format; what a user sees of the verdict is on [Cross-cutting](../features/cross-cutting-analysis.md#how-a-verdict-comes-about).

## How the verdict is computed

A tier is `low`, `medium`, `high` or `critical`. `Verdict.compute(findings)` in `src/verdict.js` takes the highest that any of five kinds of evidence gives; the renderer's own tier is one of them.

```mermaid
flowchart LR
    risk["The renderer's tier<br/>findings.risk"] --> compute["The highest wins<br/>Verdict.compute"]
    yara["YARA hits"] --> compute
    decoded["Decoded layers"] --> compute
    inner["Files inside"] --> compute
    gaps["Parts not read"] --> compute
    compute --> verdict["The verdict:<br/>a tier and its drivers<br/>findings.verdict"]
    verdict --> shown["Risk bar, verdict band,<br/>Summary"]
```

| Evidence | Where on `findings` | Lifts the tier to |
|---|---|---|
| The renderer's tier | `risk`, raised with `escalateRisk` | That tier |
| A YARA hit | `externalRefs` rows of type `IOC.YARA` | The rule's severity |
| A decoded layer | `encodedContent` | The finding's severity |
| A file inside | `inner.items`, from the contents scan | That file's own verdict |
| A part Loupe could not read | `incomplete`, see [Analysis incomplete](#analysis-incomplete) | `medium`; an `info` entry lifts nothing |

- **Drivers** are the rows at or above the tier, which the risk bar, a program's verdict band and the Summary quote.
- **The verdict is recomputed, not accumulated.** `App._updateVerdict()` does it whenever evidence changes, and `_renderSidebar` calls it first.
- **Removing evidence lowers it**: a YARA rescan without a rule, for example.

## The rules

1. **Raise `findings.risk` only with `escalateRisk(findings, tier)`** (`src/constants.js`). It never lowers the tier and is safe to repeat. The `risk-pre-stamp` gate fails the build on a direct write such as `findings.risk = 'high'`.
2. **Start at `low` and raise from evidence, never from the format.** `findings.risk` is `low`, `medium`, `high` or `critical`: not `info`, not a string of your own.
3. **Every tier above `low` needs a row at that severity that says why**, or `corpus.spec.ts` fails. One of:
   - a detection in `externalRefs`
   - an indicator rated `medium` or above
   - the macro facts (`hasMacros`, `autoExec`)
   - a reason: `escalateRisk(f, 'high', 'what was found')`
4. **Mirror every detection into `externalRefs` as an `IOC.PATTERN` row** before you derive the tier. The default rule, the Summary and the exports read `externalRefs`: a detection that is not there is invisible to them.
5. **After the renderer, nothing calls `escalateRisk`.** Code that adds evidence then pushes its rows and re-renders, so that `App._updateVerdict()` recomputes.
6. **Read the tier with `Verdict.tierOf(findings)`** or `Verdict.compute(findings).tier`, never from `findings.risk`.
7. **Say what could not be read with `analysisIncomplete`** ([below](#analysis-incomplete)), and do not call `escalateRisk` for it as well.

## Analysis incomplete

**A file whose analysis failed must never look cleaner than one whose analysis succeeded.** An analyser that recognised its format and then lost a whole part of it says so (`src/constants.js`), instead of returning what is left as if it were all:

```js
analysisIncomplete(findings, 'the VBA project could not be read', err.message, incompleteSeverity(dispatchId));
```

- **The arguments** are Loupe's words for what was lost, the error, and a severity.
- **`incompleteSeverity(id)`** gives `medium` for a format that can carry active content and `info` for one that cannot (`INCOMPLETE_PASSIVE_FORMATS`: images, tables, logs and the like).
- **Call it** when the structure will not parse, a container or a stream will not open, or a parser threw. Not for every caught exception.
- **It records** the entry on `findings.incomplete`, which `Verdict.compute` reads: a `medium` entry is a driver at `medium`, and every entry is on `verdict.incomplete`.
- **It adds the row itself**: one `externalRefs` row, "Analysis incomplete: …", flagged `_incomplete: true`.
- **The user** is told what was not read, never "nothing found": see [Damaged and ambiguous files](../features/cross-cutting-analysis.md#damaged-and-ambiguous-files).

Some losses have one place that says them:

| What was lost | Who says it |
|---|---|
| The renderer threw, timed out, or the file is past its size cap | `src/render-route.js` |
| Part of a compound (OLE) file | `OleCfbParser.noteDamage` |
| Part of a damaged ZIP | `src/zip-recover.js`, before dispatch |
| The end of a file that is cut short | The analyser, with `fileCutShort(findings, label, have, need, severity, slack)` |
| A file inside that [the contents scan](contents-scan.md) did not analyse | `Verdict.compute`: `medium` for `unreadable` and `error`; a note for `unsupported`, `encrypted` and out of time |

## The renderer's tier

At the end of `analyzeForSecurity()` the renderer derives its tier from the rows it left. Two rules are shared between renderers; the rules that particular formats keep are on [Risk tiers by format](risk-tiers-by-format.md).

| Tier | Default rule: `externalRefs` rows | [Evidence groups](#evidence-groups): counted rows |
|---|---|---|
| `critical` | Any `critical` row | Any `critical` row |
| `high` | Two or more `high` rows | `high` rows in two or more groups |
| `medium` | One `high` row | `high` rows in one group, or `medium` rows in two or more |
| `low` | Anything else | Anything else |

The helpers are in `src/renderer-helpers.js`:

- **`calibrateRiskFromEvidence(f)`** applies the default rule. The HTML and SVG renderers call it.
- **`evidenceTier(rows).tier`** is the tier by evidence groups, for renderers whose rows pile up on ordinary files.
- **`finalizeScoreBasedRisk(findings)`** is for the PGP renderer, which adds to `findings.riskScore` for each detection. It maps the score to a tier (`riskLevelFromScore()`: 50 or more `critical`, 30 `high`, 10 `medium`), then lifts it by the default rule.

## Evidence groups

Native binaries, browser extensions, MSIX / App Installer, ClickOnce and X.509 leave many rows on ordinary files, so their renderers count distinct **evidence groups** instead of rows. A row's `group` is the one independent fact it is evidence of. `high` takes two unrelated problems.

- **Rows that are views of one fact share a group.** Three all-sites host patterns and an all-pages content script are one `access` fact; an HTTP codebase and the silent install that uses it are one `transport` fact.
- **A row with group `''` is shown but never counts.** It says how a file was built or published (an unsigned package, a certificate without SAN), not what it does.
- **The tier is never above the most severe counted row**, so the rows explain it without an extra reason.
- **A `critical` row names a whole construct with no ordinary use**: a web page able to reach a native binary through an extension.
- **Rate a row for what it proves on its own.** What ordinary software asks for (an ad blocker's `<all_urls>`, a desktop MSIX's `runFullTrust`, a ClickOnce app's FullTrust) is at most one `high` row, so the file is at most `medium` until something unrelated is wrong too.
- **YARA rules for those capabilities are `medium` or `low`**, because a rule hit lifts the verdict to its severity directly.

Browser extensions, MSIX and ClickOnce set the group on each row of `_assess()`, and X.509 on each detection.

### Native binaries

A PE, ELF or Mach-O renderer records one reason row per signal with `_bumpRisk(label, delta, severity, category)`. `BinaryClass.tierFromEvidence(riskReasons)` in `src/binary-class.js` turns each category into its group:

| Category | Group |
|---|---|
| `section`, `segment`, `packer`, `entry-point` | `packing`: one UPX-packed file is one finding |
| `anti-debug`, `timing` | `evasion` |
| `capability:<cat>` | The group of `<cat>` |
| `mitigations`, `signing`, `dotnet`, `timestamp`, `stripped`, `static-link`, `library-hijack`, `entitlement` | None: how a file was built never counts, at any severity |
| Any other | The category itself |

- **`findings.riskScore` is not an input to the tier.** The sum of the deltas only places the gauge of the verdict band inside the tier.
- **An import that most software has is `low`** (`VirtualAlloc`, `execve`, `socket`, `CryptEncrypt`). `high` is for a construct with no ordinary use.

## Checking a change

| Test | What it holds |
|---|---|
| `tests/e2e-fixtures/corpus.spec.ts` | Every fixture has the tier recorded in `expected.jsonl`, and a row that explains its renderer's tier |
| `tests/unit/damage-invariant.test.js` | A binary fixture cut short keeps its verdict, and a flagged one with a bit flipped does not turn `low`, unless it says the analysis is incomplete |
| `binary-verdict-fixtures.test.js`, `package-risk-tiers.test.js`, `crypto-risk-tiers.test.js` (`tests/unit/`) | The tiers of the program, package and crypto fixtures in `examples/`, and the package rules |

- **`tests/e2e-fixtures/verdict-unexplained.json`** lists the fixtures whose renderer's tier has no such row. It is empty and may only shrink.
- **A new binary fixture** is in the damage test automatically.

After changing a signal or a rule, measure it on benign software, which should almost never be `critical` or `high`:

```bash
# PE, ELF, Mach-O: the tiers and the reasons behind every one above low
node scripts/misc/binary_verdict_corpus.js list.txt --show high

# Any format, in the browser: the renderer's tier, the verdict, and the rows
# behind every verdict at or above --show
python make.py test-build
node scripts/misc/verdict_corpus_browser.js list.txt --show high
```

`list.txt` holds one path per line. Good benign sets: a Windows tool suite, `/usr/bin` and its libraries, Homebrew bottles, popular store extensions, signed MSIX packages, `/etc/ssl/certs`.
