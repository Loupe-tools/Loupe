#!/usr/bin/env python3
"""Tests for the script-src hash gate and the tokenizer walk it relies on."""
from __future__ import annotations

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.csp import (  # noqa: E402
    ScriptElements, hash_source, page_csp, script_data_problem, script_elements, script_end,
)
from build.gate_sources import REPO  # noqa: E402
from build.gates.csp_script_hash import check_csp_script_hash, check_csp_script_hash_text  # noqa: E402


def _page(bodies, csp_sources=None, head_extra='', meta_after_first=False):
    """A page shaped like the build's: CSP meta, then script elements."""
    els = ScriptElements()
    tags = []
    for b in bodies:
        attrs = ''
        if isinstance(b, tuple):
            b, attrs = b
        tags.append(els.element(b, 'test', attrs))
    csp = page_csp(els.hash_sources() if csp_sources is None else csp_sources)
    meta = f'<meta http-equiv="Content-Security-Policy"\n        content="{csp}">'
    if meta_after_first:
        return '<!DOCTYPE html><html><head>' + tags[0] + meta + head_extra + '</head><body>' + ''.join(tags[1:]) + '</body></html>'
    return ('<!DOCTYPE html><html><head><meta charset="UTF-8">' + meta + head_extra
            + '<!-- a comment that names <script> -->' + tags[0] + '</head><body>'
            + ''.join(tags[1:]) + '</body></html>')


_BODIES = [
    '\n  var t = 1;\n  ',
    ('\n  var lazy = "<!--" + "x";\n  ', ' type="text/plain" id="loupe-lazy-x"'),
    '\nvar m = \'<meta http-equiv="Content-Security-Policy" content="\' + c + \'">\';\n',
    '\nif (a < b && c > d) { x = "<!-- <scrip" + "t> -->"; }\n',
]


class TestTokenizerWalk(unittest.TestCase):
    def test_plain_and_escaped_blocks_end_at_their_tag(self):
        for body in ('', 'x', 'a<b', '<!-- -->', '<!-->', '<!--->', '<!-- <script> -->',
                     '<!--<script></script>', '<!--<script>-->', '</scripts>', 'x</script', '</scrip>',
                     '<!-- <scriptx> ', '<!-- </style> '):
            self.assertIsNone(script_data_problem(body), body)

    def test_early_end(self):
        for body, at in (('a</script>b', 1), ('a</SCRIPT b', 1), ('a</script/', 1),
                         ('<!-- </script >', 5), ('<!--<script></script>--></script>', 24),
                         ('<!--> </script>', 6)):
            prob = script_data_problem(body)
            self.assertIsNotNone(prob, body)
            self.assertEqual(prob[0], at, body)
            self.assertIn('ends the block early', prob[1])

    def test_double_escaped_swallows_the_end_tag(self):
        for body in ('<!--<script>', '<!-- <script ', '<!--<script/', '<!--<script></script><script>'):
            prob = script_data_problem(body)
            self.assertIsNotNone(prob, body)
            self.assertIn('double escaped', prob[1])

    def test_script_end_finds_the_tokenizer_end(self):
        page = '<!--<script>--></script>tail'
        self.assertEqual(script_end(page, 0), 15)
        self.assertEqual(script_end('no end here', 0), -1)

    def test_element_refuses_a_bad_body(self):
        with self.assertRaises(SystemExit):
            ScriptElements().element('x = "</script>";', 'test')
        with self.assertRaises(SystemExit):
            ScriptElements().element('x = "<!--<script>";', 'test')

    def test_hash_is_of_the_text_the_parser_leaves(self):
        self.assertEqual(hash_source('a\r\nb\rc'), hash_source('a\nb\nc'))
        self.assertEqual(hash_source('a\0b'), hash_source('a\ufffdb'))
        # The well-known CSP example: alert('Hello, world.');
        self.assertEqual(hash_source("alert('Hello, world.');"),
                         "'sha256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob/Tng='")

    def test_walk_is_linear_on_hostile_text(self):
        for unit in ('<!--<script>', '<', '<!-- <a ', '</scrip', '<script "', '-<-<', '<!---', '<!--x'):
            text = unit * (1_000_000 // len(unit))
            t0 = time.perf_counter()
            script_end(text, 0)
            script_elements(text)
            self.assertLess(time.perf_counter() - t0, 10.0, unit)
        # Escaped with no `-->` ahead: each `<` must not search the rest again.
        text = '<!--' + '<' * 1_000_000
        t0 = time.perf_counter()
        self.assertEqual(script_end(text, 0), -1)
        self.assertLess(time.perf_counter() - t0, 10.0)

    def test_comments_outside_scripts(self):
        # `--!>` and the abrupt `<!-->` / `<!--->` end a comment; a script
        # after them is an element. `<script>` inside a comment is not.
        for comment in ('<!-- a --!>', '<!-->', '<!--->', '<!-- <script>x</script> -->'):
            page = '<p>' + comment + '<script>\nvar a;\n</script><p>'
            els = script_elements(page)
            self.assertEqual([e['text'] for e in els], ['\nvar a;\n'], comment)
        self.assertEqual(script_elements('<!-- never closed <script>x</script>'), [])


class TestGate(unittest.TestCase):
    def test_clean_page(self):
        self.assertEqual(check_csp_script_hash_text(_page(_BODIES)), [])

    def test_elements_are_found(self):
        page = _page(_BODIES).replace('\r\n', '\n')
        els = script_elements(page)
        self.assertEqual([e['text'] for e in els], [b[0] if isinstance(b, tuple) else b for b in _BODIES])
        self.assertEqual(els[1]['attrs'], ['type', 'id'])

    def test_one_hash_removed_fails(self):
        els = ScriptElements()
        for b in _BODIES:
            els.element(b[0] if isinstance(b, tuple) else b, 'test')
        sources = els.hash_sources()
        for drop in range(len(sources)):
            v = check_csp_script_hash_text(_page(_BODIES, sources[:drop] + sources[drop + 1:]))
            self.assertTrue(any('does not list' in x for x in v), v)

    def test_unsafe_inline_fails(self):
        page = _page(_BODIES)
        page = page.replace("script-src '", "script-src 'unsafe-inline' '", 1)
        v = check_csp_script_hash_text(page)
        self.assertTrue(any("allows 'unsafe-inline'" in x for x in v), v)

    def test_other_sources_fail(self):
        for extra in ("'unsafe-eval'", "'strict-dynamic'", "'nonce-abc'", 'blob:', 'data:', '*',
                      "'self'", 'https://x.invalid', "'sha384-AAAA'", "'unsafe-hashes'"):
            page = _page(_BODIES).replace("script-src '", f"script-src {extra} '", 1)
            v = check_csp_script_hash_text(page)
            self.assertTrue(any('script-src allows' in x for x in v), (extra, v))

    def test_unused_hash_fails(self):
        els = ScriptElements()
        for b in _BODIES:
            els.element(b[0] if isinstance(b, tuple) else b, 'test')
        v = check_csp_script_hash_text(_page(_BODIES, els.hash_sources() + [hash_source('alert(1)')]))
        self.assertTrue(any('no script element has' in x for x in v), v)

    def test_overriding_directives_fail(self):
        for d in ('script-src-elem', 'script-src-attr'):
            page = _page(_BODIES).replace('img-src', f"{d} 'none'; img-src", 1)
            v = check_csp_script_hash_text(page)
            self.assertTrue(any(d in x for x in v), v)

    def test_duplicate_script_src_fails(self):
        page = _page(_BODIES).replace('img-src', "script-src 'unsafe-inline'; img-src", 1)
        v = check_csp_script_hash_text(page)
        self.assertTrue(any('appears 2 times' in x for x in v), v)

    def test_missing_or_doubled_meta_fails(self):
        page = _page(_BODIES)
        self.assertTrue(check_csp_script_hash_text(page.replace('Content-Security-Policy', 'X-None')))
        a = page.index('<meta http-equiv')
        b = page.index('>', page.index('content=', a)) + 1
        doubled = page[:b] + page[a:b] + page[b:]
        v = check_csp_script_hash_text(doubled)
        self.assertTrue(any('2 Content-Security-Policy' in x for x in v), v)

    def test_meta_after_a_script_fails(self):
        v = check_csp_script_hash_text(_page(_BODIES, meta_after_first=True))
        self.assertTrue(any('comes before the CSP' in x for x in v), v)

    def test_src_attribute_fails(self):
        page = _page(_BODIES).replace('<script type="text/plain"', '<script src="x.js" type="text/plain"', 1)
        v = check_csp_script_hash_text(page)
        self.assertTrue(any('loads a file' in x for x in v), v)

    def test_injected_element_fails(self):
        page = _page(_BODIES).replace('</body>', '<script>alert(1)</script></body>')
        v = check_csp_script_hash_text(page)
        self.assertTrue(any('does not list' in x for x in v), v)

    def test_swallowed_end_tag_fails(self):
        # A block that the tokenizer leaves double escaped runs into the
        # next element: its text is no longer the one the build hashed.
        els = ScriptElements()
        good = '\nvar a = 1;\n'
        csp = page_csp([hash_source('\nx = "<!--<script>";\n'), hash_source(good)])
        page = (f'<html><head><meta http-equiv="Content-Security-Policy" content="{csp}"></head><body>'
                '<script>\nx = "<!--<script>";\n</script><script>' + good + '</script></body></html>')
        del els
        v = check_csp_script_hash_text(page)
        self.assertTrue(v)

    def test_crlf_page_matches(self):
        page = _page(['\r\n var a = 1;\r\n'])
        self.assertIn('\r\n', page)
        self.assertEqual(check_csp_script_hash_text(page), [])


class TestVendorTexts(unittest.TestCase):
    """The page's real vendor texts (highlight.js names `<!--` and
    `<script`) as the build wraps them: each ends at its own tag, and a
    page missing any one hash fails."""

    def test_vendor_page_with_one_hash_removed_fails(self):
        vendor = os.path.join(REPO, 'vendor')
        names = sorted(n for n in os.listdir(vendor) if n.endswith('.js'))
        self.assertGreaterEqual(len(names), 10)
        bodies = []
        for n in names:
            with open(os.path.join(vendor, n), encoding='utf-8') as fh:
                bodies.append('\n' + fh.read() + '\n  ')
        page = _page(bodies)
        self.assertEqual(check_csp_script_hash_text(page), [])
        els = ScriptElements()
        for b in bodies:
            els.element(b, 'vendor')
        sources = els.hash_sources()
        v = check_csp_script_hash_text(_page(bodies, sources[1:]))
        self.assertTrue(any('does not list' in x for x in v), v)


class TestBuiltBundles(unittest.TestCase):
    """The pages in docs/, when they were built with script-src hashes.
    make.py runs gate-tests before it builds, so a page left by an older
    tree is skipped, not failed; build.py runs the gate on each page it
    writes."""

    def _bundle(self, name):
        path = os.path.join(REPO, 'docs', name)
        if not os.path.isfile(path):
            self.skipTest(f'docs/{name} not built')
        with open(path, encoding='utf-8', newline='') as fh:
            page = fh.read()
        head = page[:page.find('</head>')]
        if "script-src 'sha256-" not in head:
            self.skipTest(f'docs/{name} was built without script-src hashes')
        return path, page, head

    def test_built_bundles_pass_and_fail_with_one_hash_removed(self):
        for name in ('index.html', 'index.test.html'):
            with self.subTest(name):
                path, page, head = self._bundle(name)
                self.assertEqual(check_csp_script_hash(path), [])
                hashes = [w for w in head.split() if w.startswith("'sha256-")]
                self.assertGreaterEqual(len(hashes), 16)
                for h in (hashes[0], hashes[-1]):
                    removed = page.replace(' ' + h.rstrip(';'), '', 1)
                    self.assertNotEqual(removed, page)
                    v = check_csp_script_hash_text(removed, name)
                    self.assertTrue(any('does not list' in x for x in v), v)
                back = page.replace("script-src '", "script-src 'unsafe-inline' '", 1)
                v = check_csp_script_hash_text(back, name)
                self.assertTrue(any("allows 'unsafe-inline'" in x for x in v), v)


if __name__ == '__main__':
    unittest.main()
