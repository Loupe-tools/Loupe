#!/usr/bin/env python3
"""Unit tests for scripts/build/strip_comments.py."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.strip_comments import strip_css_comments, strip_js_comments  # noqa: E402


class StripJsTests(unittest.TestCase):
    def test_line_and_block_comments_become_space(self):
        src = 'const a = 1; // tail\nconst b = /* mid */ 2;\n'
        out = strip_js_comments(src)
        self.assertEqual(out, 'const a = 1;  \nconst b =   2;\n')

    def test_comment_is_whitespace_not_a_joiner(self):
        self.assertEqual(strip_js_comments('return/**/1'), 'return 1')

    def test_string_and_template_keep_comment_glyphs(self):
        src = 'const s = "http://x";\nconst t = `// not\\n/*no*/`;\n'
        self.assertEqual(strip_js_comments(src), src)

    def test_template_expression_strips_its_own_comments(self):
        src = 'const t = `pre ${1 /* c */ + 2} // kept`;\n'
        out = strip_js_comments(src)
        self.assertIn('1   + 2', out)
        self.assertIn('// kept', out)

    def test_regex_with_slashes_survives(self):
        src = 'if (/^file:\\/\\//i.test(t)) {}\nconst re = /https?:\\/\\//g;\n'
        self.assertEqual(strip_js_comments(src), src)

    def test_division_is_not_a_regex(self):
        src = 'const n = {a:1} / 2;\n'
        self.assertEqual(strip_js_comments(src), src)

    def test_regex_statement_after_block(self):
        src = 'function f(){}\n/a/.test("a");\n'
        self.assertEqual(strip_js_comments(src), src)

    def test_line_comment_after_regex(self):
        src = 'const re = /a/g; // note\n'
        self.assertEqual(strip_js_comments(src), 'const re = /a/g;  \n')

    def test_block_comment_keeps_newlines(self):
        src = 'const a = 1;\n/* line2\nline3 */\nconst b = 2;\n'
        out = strip_js_comments(src)
        self.assertEqual(out.count('\n'), src.count('\n'))
        self.assertNotIn('line2', out)
        self.assertIn('const b = 2;', out)

    def test_idempotent(self):
        src = 'return /* x */ 1; // y\nconst s = "/* no */";\n'
        once = strip_js_comments(src)
        self.assertEqual(strip_js_comments(once), once)


class StripCssTests(unittest.TestCase):
    def test_strips_comment_keeps_rule_and_newline(self):
        src = 'a{color:red;}\n/* note\nstill */\nb{color:blue;}\n'
        out = strip_css_comments(src)
        self.assertNotIn('note', out)
        self.assertIn('a{color:red;}', out)
        self.assertIn('b{color:blue;}', out)
        self.assertEqual(out.count('\n'), src.count('\n'))

    def test_string_keeps_comment_glyphs(self):
        src = 'a{content:"/* not a comment */";}\n'
        self.assertEqual(strip_css_comments(src), src)


class StripSrcTreeTests(unittest.TestCase):
    def test_every_src_js_file_still_parses(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('node not on PATH')
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        src = os.path.join(root, 'src')
        failed = []
        checked = 0
        for dirpath, _, names in os.walk(src):
            for name in names:
                if not name.endswith('.js'):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding='utf-8') as fh:
                    raw = fh.read()
                stripped = strip_js_comments(raw)
                # Line count is part of the stack-trace contract.
                self.assertEqual(
                    stripped.count('\n'), raw.count('\n'),
                    path,
                )
                proc = subprocess.run(
                    [node, '--check', '-'],
                    input=stripped,
                    text=True,
                    capture_output=True,
                )
                checked += 1
                if proc.returncode != 0:
                    failed.append(path + '\n' + (proc.stderr or proc.stdout))
        self.assertGreater(checked, 100)
        self.assertEqual(failed, [], '\n'.join(failed[:8]))


if __name__ == '__main__':
    unittest.main()
