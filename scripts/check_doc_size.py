#!/usr/bin/env python3
"""CLI for the doc size gate (the caps are DOC_CAPS in build/gates/doc_size.py).

    python scripts/check_doc_size.py              # the docs of this checkout
    python scripts/check_doc_size.py --root DIR   # the same docs under DIR
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_size import DOC_CAPS, advice, check_doc_size, measure  # noqa: E402

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cap(value: object) -> str:
    return 'no cap' if value is None else f'cap {value:,}'


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = _REPO
    if args[:1] == ['--root'] and len(args) == 2:
        root = args[1]
    elif args:
        print(__doc__, file=sys.stderr)
        return 2
    violations = check_doc_size(root)
    if not violations:
        for cap in DOC_CAPS:
            with open(os.path.join(root, cap.path), 'rb') as fh:
                size, widest = measure(fh.read())
            print(
                f'OK    doc size: {cap.path} {size:,} bytes ({_cap(cap.max_bytes)}), '
                f'largest block {widest} words ({_cap(cap.max_block_words)})'
            )
        return 0
    print(f'FAIL  doc size violations: {len(violations)}', file=sys.stderr)
    for v in violations:
        print(f'  • {v}', file=sys.stderr)
    for cap in DOC_CAPS:
        # A doc that is too large gets the advice; one that is not there does not.
        if any(v.startswith(cap.path + ':') and not v.endswith('but not found') for v in violations):
            print(f'What to do — {advice(cap)}.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
