#!/usr/bin/env python3
"""CLI for the Node build's contract gate (scripts/build/gates/node_contract.py):
dist/loupe-mcp.js may read files and run threads, and nothing else."""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gate_sources import REPO  # noqa: E402
from build.gates.node_contract import check_node_contract  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description='Check dist/loupe-mcp.js against its capability allow-list')
    parser.add_argument('--bundle', default=os.path.join(REPO, 'dist', 'loupe-mcp.js'))
    args = parser.parse_args()
    violations = check_node_contract(args.bundle)
    if not violations:
        print('OK    dist/loupe-mcp.js: reads files and runs threads, nothing else')
        return 0
    print(f'FAIL  node contract: {len(violations)}', file=sys.stderr)
    for v in violations:
        print(f'  • {v}', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
