#!/usr/bin/env python3
"""CLI for the script-src hash gate (scripts/build/gates/csp_script_hash.py)."""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gate_sources import REPO  # noqa: E402
from build.gates.csp_script_hash import check_csp_script_hash  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check that the built page's script-src is the hashes of its own script elements")
    parser.add_argument(
        '--bundle', default=os.path.join(REPO, 'docs', 'index.html'),
        help='Path to built bundle (default: docs/index.html)',
    )
    args = parser.parse_args()
    violations = check_csp_script_hash(args.bundle)
    if not violations:
        print(f'OK    script-src of {os.path.relpath(args.bundle, REPO)} is the hashes of its script elements')
        return 0
    print(f'FAIL  script-src hashes: {len(violations)}', file=sys.stderr)
    for v in violations:
        print(f'  • {v}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
