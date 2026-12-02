#!/usr/bin/env python3
"""gen_expected.py — write tests/e2e-fixtures/expected.jsonl.

`expected.jsonl` holds one record per file under `examples/`: what
`tests/e2e-fixtures/corpus.spec.ts` must see when it opens the file
(route, format, exact verdict tier, the YARA rules that fire, indicator
types, a lower bound on the indicator count, and the row count for a
Timeline; a Timeline shows no verdict, so its tier is the one its bytes
get without a view, as in the contents scan).

The records are observed, not written by hand. Run the corpus spec in
update mode, which opens every file on disk and writes what it saw to
`dist/corpus/slice-*.jsonl`; this script merges the slices:

    LOUPE_UPDATE=1 python scripts/run_tests_e2e.py tests/e2e-fixtures/corpus.spec.ts
    python scripts/gen_expected.py
    git diff tests/e2e-fixtures/expected.jsonl

Read the diff. Every changed line should follow from the change you
made: a tier that moved, a rule that no longer fires and an indicator
type that disappeared are regressions until shown otherwise.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICES = REPO_ROOT / 'dist' / 'corpus'
EXAMPLES = REPO_ROOT / 'examples'
OUT = REPO_ROOT / 'tests' / 'e2e-fixtures' / 'expected.jsonl'


def corpus_on_disk() -> list[str]:
    out = []
    for cat in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
        for f in sorted(p for p in cat.iterdir() if p.is_file()):
            out.append(f'examples/{cat.name}/{f.name}')
    return out


def main() -> int:
    slices = sorted(SLICES.glob('slice-*.jsonl')) if SLICES.is_dir() else []
    if not slices:
        sys.stderr.write(
            'error: no dist/corpus/slice-*.jsonl — run\n'
            '       LOUPE_UPDATE=1 python scripts/run_tests_e2e.py '
            'tests/e2e-fixtures/corpus.spec.ts\n       first.\n')
        return 2

    records: dict[str, dict] = {}
    for path in slices:
        for line in path.read_text(encoding='utf-8').splitlines():
            if line.strip():
                rec = json.loads(line)
                records[rec['path']] = rec

    on_disk = corpus_on_disk()
    missing = [p for p in on_disk if p not in records]
    extra = [p for p in records if p not in set(on_disk)]
    if missing or extra:
        for p in missing:
            sys.stderr.write(f'error: no observation for {p}\n')
        for p in extra:
            sys.stderr.write(f'error: observation for {p}, which is not on disk\n')
        sys.stderr.write('The slices are stale or incomplete; run the update again.\n')
        return 1

    with OUT.open('w', encoding='utf-8', newline='\n') as fh:
        for p in sorted(records):
            fh.write(json.dumps(records[p], sort_keys=True, separators=(',', ':')) + '\n')

    print(f'OK  Wrote {len(records)} records → {OUT.relative_to(REPO_ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
