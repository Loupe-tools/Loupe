#!/usr/bin/env python3
"""Unit tests for the Node build's contract gate (scripts/build/gates/node_contract.py)."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.node_contract import check_node_contract  # noqa: E402

HIDE = 'module, exports, define, require, global, process, Buffer, __filename, __dirname'
GOOD = (
    "const __LOUPE_NODE_WORKERS = {\n  'yara': function (self, window, document, globalThis, " + HIDE + ") {\n  },\n};\n"
    'function __loupeAnalysisRealm(__workers, __threads, ' + HIDE + ') { require("http"); }\n'
    'function __loupeReportRealm(window, document, ' + HIDE + ') {}\n'
    '/* @loupe-node:host */\n'
    "(function () { const fs = require('node:fs'); const wt = require('node:worker_threads');\n"
    "  __loupeAnalysisRealm(__LOUPE_NODE_WORKERS, threads); __loupeReportRealm({}, undefined); })();\n"
)


def check(text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'loupe-mcp.js')
        with open(p, 'w', encoding='utf-8') as fh:
            fh.write(text)
        return check_node_contract(p)


class NodeContractTest(unittest.TestCase):
    def test_good_bundle_passes(self):
        self.assertEqual(check(GOOD), [])

    def test_host_require_outside_allow_list(self):
        for mod in ("'node:child_process'", "'child_process'", "'node:net'", "'https'", "'node:vm'"):
            out = check(GOOD.replace("require('node:fs')", 'require(' + mod + ')'))
            self.assertTrue(any('allow-list' in v for v in out), mod)

    def test_host_dynamic_require_and_import(self):
        self.assertTrue(check(GOOD.replace("require('node:fs')", 'require(name)')))
        self.assertTrue(any('import' in v for v in check(GOOD.replace('})();', 'import("x"); })();'))))

    def test_host_writes_and_network(self):
        for bad in ('fs.writeFileSync(p, x);', 'fs.mkdirSync(p);', 'fetch(u);', 'new WebSocket(u);', 'eval(s);', 'process.binding("fs");'):
            self.assertTrue(check(GOOD.replace('})();', bad + ' })();')), bad)

    def test_realm_must_hide_node_names(self):
        out = check(GOOD.replace('function __loupeAnalysisRealm(__workers, __threads, ' + HIDE, 'function __loupeAnalysisRealm(__workers, __threads, module, exports'))
        self.assertTrue(any('does not hide' in v for v in out))

    def test_host_must_not_pass_node_names_in(self):
        out = check(GOOD.replace('__loupeAnalysisRealm(__LOUPE_NODE_WORKERS, threads)', '__loupeAnalysisRealm(__LOUPE_NODE_WORKERS, threads, module, exports, null, require)'))
        self.assertTrue(any('more than the worker bundles' in v for v in out))
        out = check(GOOD.replace('__loupeAnalysisRealm(__LOUPE_NODE_WORKERS, threads)', '__loupeAnalysisRealm(__LOUPE_NODE_WORKERS, require)'))
        self.assertTrue(any('more than the worker bundles' in v for v in out))

    def test_one_marker(self):
        self.assertTrue(check(GOOD.replace('/* @loupe-node:host */', '')))


if __name__ == '__main__':
    unittest.main()
