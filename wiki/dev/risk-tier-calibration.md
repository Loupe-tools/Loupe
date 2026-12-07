# Risk Tier Calibration

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

Risk Tier Calibration, in 2 pages: **Risk tier calibration** · [Risk tiers by format](risk-tiers-by-format.md)

**The verdict.** `findings.risk` is the *renderer's* tier. The tier the
analyst sees is `findings.verdict`, computed by `Verdict.compute(findings)`
(`src/verdict.js`) from whatever evidence is on `findings` at that moment:

| Evidence | Lifts the tier to |
|---|---|
| `findings.risk` (the renderer, via `escalateRisk`) | that tier |
| a YARA hit (`externalRefs`, `IOC.YARA`) | the rule's severity |
| a decoded payload (`encodedContent`) | the finding's severity |
| a file inside (`inner.items`, from [the contents scan](contents-scan.md)) | that file's own verdict |
| a part Loupe could not read (`findings.incomplete`, see below), or a file inside whose bytes would not come out or whose analysis failed | medium (an info entry changes no tier) |

The verdict is the highest of the five, plus `drivers`: the rows at or
above the tier, which the sidebar banner, the binary verdict band and
the Summary report quote. `App._updateVerdict()` recomputes it whenever
evidence changes and `_renderSidebar` calls it first, so code that adds
evidence after the renderer **pushes rows and re-renders; it never
calls `escalateRisk`**. Because the verdict is recomputed, removing
evidence (a YARA rescan without a rule) lowers it. Read the tier with
`Verdict.tierOf(findings)` or `Verdict.compute(findings).tier`, not
`findings.risk`.

**Every tier above `low` needs a row that says why**: a detection in
`externalRefs`, an indicator rated `medium` or above, the macro facts
(`hasMacros`, `autoExec`), or a reason passed as
`escalateRisk(f, tier, 'reason')`. `corpus.spec.ts` fails on a
fixture whose renderer tier has no such row;
`tests/e2e-fixtures/verdict-unexplained.json` lists known gaps (it is
empty) and may only shrink.

**Analysis incomplete.** A file whose analysis failed must never look
cleaner than one whose analysis succeeded. When an analyser recognised
its format and then lost a whole part of it (the structure will not
parse, a container or a stream will not open, a parser threw), call

```js
analysisIncomplete(findings, 'the VBA project could not be read', err.message, incompleteSeverity(dispatchId));
```

(`src/constants.js`) instead of returning what is left as if it were all.
`what` is Loupe's words for what was lost, `why` the error;
`incompleteSeverity(id)` is `'medium'` for a format that can carry active
content and `'info'` for one that cannot (images, tables, logs:
`INCOMPLETE_PASSIVE_FORMATS`). It records `{ what, why, severity }` on
`findings.incomplete` and pushes one `externalRefs` row ("Analysis
incomplete: …", `_incomplete: true`, category `incomplete` in the
report). `Verdict.compute` reads `findings.incomplete` (do not also call
`escalateRisk`): a medium entry is a driver at medium, and every entry is
on `verdict.incomplete`, so the headline says "Analysis incomplete"
rather than "No threats detected", the report marks the node
`analysis.status: 'incomplete'`, the Summary says what could not be read
instead of "nothing found", and a container's row says "not fully read".
A file that ends before its own structure says it does (a download cut
short) calls `fileCutShort(findings, label, have, need, severity, slack)`
(`src/constants.js`), which words it the same way for every format.
`RenderRoute` does it for a renderer that throws, times out or is past
its size cap; `OleCfbParser.noteDamage` for a compound file;
`src/zip-recover.js` reads damaged ZIPs before dispatch. A member the
contents scan could not read (`unreadable`, `error`) makes its container
medium; one in a form Loupe does not unpack (`unsupported`, `encrypted`)
or that ran out of time is noted. Use it where a whole analysis, container,
stream or section is lost, not for every caught exception.
`tests/unit/damage-invariant.test.js` holds every analyser to it: each
binary fixture cut short (30 %, 70 %, 97 %, one byte short) must keep its
verdict or say the analysis is incomplete, and three single-bit flips may
not turn a flagged fixture "low" without saying so. A new binary fixture
is in it automatically; a new format whose analyser swallows damage fails
it.

**The renderer's tier.**
`findings.risk ∈ {'low', 'medium', 'high', 'critical'}` — never
`'info'`, never a bespoke string. Tier is **evidence-based**, not
format-based: initialise `'low'`, then at the end of
`analyzeForSecurity()` derive from `externalRefs` severity counts:

```js
const highs   = f.externalRefs.filter(r => r.severity === 'high').length;
const hasCrit = f.externalRefs.some(r => r.severity === 'critical');
const hasMed  = f.externalRefs.some(r => r.severity === 'medium');
if      (hasCrit)    f.risk = 'critical';
else if (highs >= 2) f.risk = 'high';
else if (highs >= 1) f.risk = 'medium';
else if (hasMed)     f.risk = 'low';
```

Always write through `escalateRisk(f, tier)` — rank-monotonic, never
lowers, safe to repeat. Direct writes are rejected by the build gate.
Mirror every Detection into `externalRefs` as `IOC.PATTERN` first or
YARA-only findings are invisible to this calculation.

Tripwire renderers (HTML, SVG, …) call `calibrateRiskFromEvidence(f)`
from `src/renderer-helpers.js` at the end of `analyzeForSecurity()`.

The PGP renderer accumulates `findings.riskScore` per detection and
calls `finalizeScoreBasedRisk(findings)` — same module — which maps the
score to a tier (`riskLevelFromScore()`: ≥50 critical, ≥30 high, ≥10
medium) and then lifts it from `externalRefs` like the rule above.

**Evidence groups.** Renderers whose rows pile up on ordinary files —
native binaries, browser extensions, MSIX / App Installer, ClickOnce,
X.509 — count the same rule over distinct **evidence groups** instead
of raw rows, with `evidenceTier(rows)` (`src/renderer-helpers.js`). Each
row carries a `group`: the one independent fact it is evidence of.

| Evidence | Tier |
|---|---|
| any `critical` row | critical |
| `high` rows in ≥ 2 groups | high |
| `high` rows in 1 group | medium |
| `medium` rows in ≥ 2 groups | medium |
| anything else | low |

- Rows that are views of one fact share a group: three all-sites host
  patterns and an all-pages content script are one `access` fact; an
  HTTP codebase and the silent install that uses it are one `transport`
  fact; full trust and `broadFileSystemAccess` are one `reach` fact.
- A row with group `''` is shown but never counts: how a file was
  built or published (an unsigned XPI, MSIX or ClickOnce manifest, a
  certificate without SAN), not what it does.
- The tier is never above the most severe counted row, so the rows
  explain it without an extra reason. A `critical` row names a whole
  construct with no ordinary use (a web page able to reach a native
  binary through an extension; a full-trust ClickOnce app with an
  AppDomainManager override delivered from a throwaway host).
- Rate a row for what it proves on its own. What ordinary software in
  the format asks for (an ad blocker's `<all_urls>` and
  `webRequestBlocking`, a desktop MSIX's `runFullTrust`, a ClickOnce
  app's FullTrust) is at most one `high` row, so the file is at most
  medium until something unrelated is wrong too. YARA rules for those
  capabilities are `medium` or `low`, since a rule hit lifts the
  verdict to its severity directly.

Browser extensions, MSIX and ClickOnce tag each `_assess()` row with
its group; X.509 tags each detection. Native binaries (PE, ELF, Mach-O)
record one reason row per signal with `_bumpRisk(label, delta,
severity, category)` and `BinaryClass.tierFromEvidence(riskReasons)`
(`src/binary-class.js`) maps each category to its group before calling
`evidenceTier`:

- A group is the row's category, with `capability:<cat>` folded into
  `<cat>` and correlated categories merged: `section`, `segment`,
  `packer` and `entry-point` are all `packing`; `anti-debug` and
  `timing` are `evasion`. One UPX-packed file is one finding.
- **Hygiene categories never count**, at any severity: `mitigations`,
  `signing`, `dotnet`, `timestamp`, `stripped`, `static-link`,
  `library-hijack`, `entitlement`. They describe how a file was built,
  not what it does.
- `findings.riskScore` (the sum of deltas) only positions the
  verdict-band gauge inside the tier. It is not an input to the tier.
- Rate a signal for what it proves. An import that most software has
  (`VirtualAlloc`, `execve`, `socket`, `CryptEncrypt`) is `low`; `high`
  is for a construct with no ordinary use.

After changing a signal or the rule, measure it on benign software:

```bash
node scripts/misc/binary_verdict_corpus.js list.txt --show high
```

`list.txt` is one path per line (a Windows tool suite, a sample of
`/usr/bin` and its libraries, Homebrew bottles for Mach-O). It prints the tier distribution and the
reasons behind every non-low verdict. Benign software should be almost
never `critical` or `high`. `tests/unit/binary-verdict-fixtures.test.js`
pins the tiers of the fixtures in `examples/`.

For formats that need the browser to analyse (extensions, MSIX /
App Installer, ClickOnce, X.509, or anything else), open the corpus in
the test bundle instead:

```bash
python make.py test-build
node scripts/misc/verdict_corpus_browser.js list.txt --show high
```

It prints the renderer tier and the verdict (with YARA and decoded
payloads) per format, and the rows behind every verdict at or above
`--show`. Popular store extensions, signed Store / GitHub-release MSIX
packages, published ClickOnce manifests and `/etc/ssl/certs` make a
good benign set. `tests/unit/package-risk-tiers.test.js` and
`tests/unit/crypto-risk-tiers.test.js` pin the rules and fixtures.
