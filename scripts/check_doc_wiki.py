#!/usr/bin/env python3
"""CLI for the doc wiki gate: the pages under wiki/ can be published to the Wiki tab."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_wiki import check_doc_wiki  # noqa: E402


def main() -> int:
    problems = check_doc_wiki()
    if not problems:
        print('OK    doc wiki: wiki/ builds into the Wiki tab, every page listed and every link placed')
        return 0
    print(f'FAIL  the Wiki tab cannot be built from wiki/: {len(problems)} problem(s)', file=sys.stderr)
    for p in problems:
        print(f'  • {p}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
