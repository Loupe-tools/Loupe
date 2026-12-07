#!/usr/bin/env python3
"""CLI for the doc links gate: relative links and anchors in the Markdown docs."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_links import check_doc_links  # noqa: E402


def main() -> int:
    violations = check_doc_links()
    if not violations:
        print('OK    doc links: every relative link and anchor in the Markdown docs resolves')
        return 0
    print(f'FAIL  doc link violations: {len(violations)}', file=sys.stderr)
    for v in violations:
        print(f'  • {v}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
