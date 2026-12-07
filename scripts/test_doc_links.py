#!/usr/bin/env python3
"""Unit tests for the doc links gate."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_links import Doc, Slugger, check_doc_links, heading_text, is_doc, slug  # noqa: E402


def _tree(files: dict[str, str | bytes]) -> str:
    root = tempfile.mkdtemp(prefix='loupe-doc-links-')
    for rel, content in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = 'wb' if isinstance(content, bytes) else 'w'
        with open(path, mode, **({} if isinstance(content, bytes) else {'encoding': 'utf-8'})) as fh:
            fh.write(content)
    return root


class _TreeCase(unittest.TestCase):
    def check(self, files: dict[str, str | bytes]) -> list[str]:
        root = _tree(files)
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return check_doc_links(root)


class TestLiveTree(unittest.TestCase):
    def test_live_tree_clean(self) -> None:
        self.assertEqual(check_doc_links(), [])


class TestAnchors(unittest.TestCase):
    # Each pair is a heading of this repository and the id GitHub gave it
    # (the rendered page, `contents` API with `Accept: application/vnd.github.html`).
    GITHUB = [
        ('🛡 Supported Formats', '-supported-formats'),
        ('✏️ Scratchpad', '\ufe0f-scratchpad'),
        ('Loupe — Feature Reference', 'loupe--feature-reference'),
        ('Native binaries (PE / ELF / Mach-O)', 'native-binaries-pe--elf--mach-o'),
        ('Documents & Office', 'documents--office'),
        ('Format × contents matrix', 'format--contents-matrix'),
        ('STIX 2.1 IOC → pattern mapping', 'stix-21-ioc--pattern-mapping'),
        ('Determinism & `SOURCE_DATE_EPOCH`', 'determinism--source_date_epoch'),
        ('What Loupe does **not** protect against', 'what-loupe-does-not-protect-against'),
        ('The MCP server (`dist/loupe-mcp.js`)', 'the-mcp-server-distloupe-mcpjs'),
        ("Nicelist tagging — read tags, don't recompute", 'nicelist-tagging--read-tags-dont-recompute'),
        ('Drill-down: the `open-inner-file` event protocol', 'drill-down-the-open-inner-file-event-protocol'),
        ('Security-relevant default (CSP / parser limits / sandbox flags)',
         'security-relevant-default-csp--parser-limits--sandbox-flags'),
    ]

    def test_github_ids(self) -> None:
        for heading, want in self.GITHUB:
            self.assertEqual(slug(heading_text(heading)), want, heading)

    def test_what_is_kept_and_dropped(self) -> None:
        self.assertEqual(slug('Tab\there'), 'tabhere')
        self.assertEqual(slug('two  spaces'), 'two--spaces')
        self.assertEqual(slug('½ ① x² ٣ Ⅷ'), '--x-٣-ⅷ')                 # other numbers go, digits and letter numbers stay
        self.assertEqual(slug('snake_case ‿'), 'snake_case-‿')           # connector punctuation stays
        self.assertEqual(slug('Ünïcödé ÀÉ 日本語'), 'ünïcödé-àé-日本語')
        self.assertEqual(slug('👨\u200d👩 family'), '-family')             # a joiner is a format character
        self.assertEqual(slug('a — b – c ‐ d - e'), 'a--b--c--d---e')

    def test_heading_text(self) -> None:
        self.assertEqual(heading_text('[link text](http://example.com/a_b) after'), 'link text after')
        self.assertEqual(heading_text('![alt words](x.png) image'), 'image')
        self.assertEqual(heading_text('<kbd>Ctrl</kbd> + key &amp; &lt;tag&gt;'), 'Ctrl + key & <tag>')
        self.assertEqual(heading_text('_emph_ and __strong__ and `code_span_x` snake_case'),
                         'emph and strong and code_span_x snake_case')
        self.assertEqual(heading_text(r'\*escaped\* \_x\_'), '*escaped* _x_')
        self.assertEqual(heading_text('under_score __ _ end'), 'under_score __ _ end')

    def test_repeated_heading(self) -> None:
        s = Slugger()
        self.assertEqual([s.add('Dup'), s.add('Dup'), s.add('dup'), s.add('Dup-1')],
                         ['dup', 'dup-1', 'dup-2', 'dup-1-1'])
        d = Doc('# The report\n## The report\ntext\n### The report\n')
        self.assertEqual([a for _l, _lv, _t, a in d.headings], ['the-report', 'the-report-1', 'the-report-2'])

    def test_heading_forms(self) -> None:
        d = Doc('\n'.join([
            '# One #', '##No space', '## C# and F#', '####### seven', '', 'Setext', '===',
            'Two *lines*', 'of it', '---', '> ## In a quote', '- ## In a list', '   ### Indented',
            '    # code, four spaces in', '- item', '---', '| a |', '---',
        ]))
        self.assertEqual([(lv, a) for _l, lv, _t, a in d.headings], [
            (1, 'one'), (2, 'c-and-f'), (1, 'setext'), (2, 'two-lines-of-it'),
            (2, 'in-a-quote'), (2, 'in-a-list'), (3, 'indented'),
        ])
        # A paragraph runs on until a blank line: all of it is the heading.
        self.assertEqual(Doc('####### seven\nSetext\n===\n').headings[0][3], '-seven-setext')

    def test_headings_in_code_are_not_anchors(self) -> None:
        d = Doc('```bash\n# a comment\n```\n~~~\n## another\n~~~\n<!--\n# hidden\n-->\n# real\n```\n# open to the end\n')
        self.assertEqual(d.anchors, {'real'})

    def test_html_anchor(self) -> None:
        d = Doc('text <a id="here"></a> and <a name=there>x</a> and `<a id="not">`\n')
        self.assertEqual(d.anchors, {'here', 'there'})


class TestLinks(unittest.TestCase):
    def links(self, text: str) -> list[str]:
        return [dest for _line, dest in Doc(text).links]

    def test_forms(self) -> None:
        self.assertEqual(self.links('[a](one.md) ![i](two.png) [b](<three four.md>) [c](five.md "title")'),
                         ['one.md', 'two.png', 'three four.md', 'five.md'])
        self.assertEqual(self.links('[![alt](img.png)](page.md)'), ['img.png', 'page.md'])
        self.assertEqual(self.links('[a (b)](c(d).md) [e](f\\).md)'), ['c(d).md', 'f).md'])
        self.assertEqual(self.links('[wrapped\ntext](x.md#frag)'), ['x.md#frag'])
        self.assertEqual(self.links('<img src="a.png" data-src="no.png"> <a href=\'b.md\'>b</a> <a HREF=c.md>'),
                         ['a.png', 'b.md', 'c.md'])
        self.assertEqual(self.links('[ref]: target.md "title"\n\n[x][ref]\n'), ['target.md'])
        self.assertEqual(self.links('| [a](x.md) | `[b](y.md)` |\n| [c](z.md) | d |\n'), ['x.md', 'z.md'])
        self.assertEqual(self.links('# Heading with [a link](h.md)\n'), ['h.md'])
        self.assertEqual(self.links('- item [a](one.md)\n  more [b](two.md)\n> quoted [c](three.md)\n'),
                         ['one.md', 'two.md', 'three.md'])

    def test_not_links(self) -> None:
        self.assertEqual(self.links('`[a](x.md)` and ``[b](`y.md`)`` and \\[c\\](z.md) and [d] (w.md)'), [])
        self.assertEqual(self.links('a code span `that wraps\n[a](x.md) over` a line'), [])
        self.assertEqual(self.links('```\n[a](x.md)\n```\n~~~md\n[b](y.md)\n~~~\n'), [])
        self.assertEqual(self.links('<!-- [a](x.md) -->\n\n<!--\n[b](y.md)\n\n[c](z.md)\n-->\n'), [])
        self.assertEqual(self.links('text <!-- [a](x.md) --> [b](real.md)'), ['real.md'])
        self.assertEqual(self.links('[a](x.md'), [])
        self.assertEqual(self.links('[a](x y.md)'), [])
        self.assertEqual(self.links('`[char](0x4A -bxor 3)`'), [])
        self.assertEqual(self.links('[^1]: a footnote, not.md\n'), [])
        # A link in a link is not one: the outer brackets are text.
        self.assertEqual(self.links('[a [b](inner.md) c](outer.md)'), ['inner.md'])

    def test_line_numbers(self) -> None:
        d = Doc('one\n\n[a](x.md)\nand [b\nc](y.md)\n\n| [d](z.md) |\n')
        self.assertEqual(d.links, [(3, 'x.md'), (5, 'y.md'), (7, 'z.md')])


class TestSpans(unittest.TestCase):
    """Where each destination is written: what a rewriter replaces."""

    def written(self, text: str) -> list[tuple[str, str, bool, bool]]:
        lines = text.split('\n')
        doc = Doc(text)
        self.assertEqual([(s.line, s.dest) for s in doc.spans], doc.links)
        return [(lines[s.line - 1][s.start:s.end], s.dest, s.embedded, s.html) for s in doc.spans]

    def test_spans(self) -> None:
        self.assertEqual(self.written(
            "- item [a](one.md) and <a href='b.md'>b</a>\n"
            '  more [b](<two three.md> "t") ![i](img.png)\n'
            '> quoted [c](th\\)ree.md) <img src=x.png alt=y>\n'
            '\n'
            '[ref]: <target.md> "title"\n'
            '\n'
            ' - [ref2]: t2.md\n'
            '## Head [h](h.md) ##\n'
            '| [a](x&amp;y.md) | <a HREF="q&amp;r.md"> |\n'
            '[wrapped\n'
            'text](w.md#frag) [![alt](in.png)](out.md)\n'
        ), [
            ('one.md', 'one.md', False, False), ('b.md', 'b.md', False, True),
            ('two three.md', 'two three.md', False, False), ('img.png', 'img.png', True, False),
            ('th\\)ree.md', 'th)ree.md', False, False), ('x.png', 'x.png', True, True),
            ('target.md', 'target.md', False, False), ('t2.md', 't2.md', False, False),
            ('h.md', 'h.md', False, False),
            ('x&amp;y.md', 'x&y.md', False, False), ('q&amp;r.md', 'q&r.md', False, True),
            ('w.md#frag', 'w.md#frag', False, False), ('in.png', 'in.png', True, False), ('out.md', 'out.md', False, False),
        ])

    def test_spans_of_the_docs(self) -> None:
        # In this repository's docs every destination is written as it is read.
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        seen = 0
        for rel in ('README.md', 'FEATURES.md', 'SECURITY.md', 'CONTRIBUTING.md', 'wiki/README.md',
                    'wiki/features/user-interface.md', 'wiki/dev/building-from-source.md'):
            with open(os.path.join(repo, rel), encoding='utf-8') as fh:
                for raw, dest, _embedded, _html in self.written(fh.read()):
                    self.assertEqual(raw, dest, rel)
                    seen += 1
        self.assertGreater(seen, 100)


class TestCheck(_TreeCase):
    def test_resolves(self) -> None:
        self.assertEqual(self.check({
            'README.md': '[w](wiki/README.md) [p](wiki/a/page.md#two-words) [dir](wiki/) [top](#loupe)\n# Loupe\n'
                         '[ext](https://example.invalid/x.md) [mail](mailto:a@b.invalid) [rel](//example.invalid/y)\n'
                         '[abs](/wiki/a/page.md) [enc](wiki/a/page.md#%EF%B8%8F-pencil) [q](wiki/a/page.md?plain=1#two-words)\n'
                         '[src](src/app.js#L10)\n',
            'wiki/README.md': '[up](../README.md#loupe) [page](a/page.md)\n',
            'wiki/a/page.md': '# Page\n## Two words\n## ✏️ Pencil\n[self](#page) [img](../../shot.png)\n',
            'shot.png': b'\x89PNG',
            'src/app.js': '//\n',
        }), [])

    def test_broken(self) -> None:
        got = self.check({
            'README.md': '# T\n[a](missing.md)\n[b](wiki/page.md#nope)\n[c](#nope)\n[d](../outside.md)\n'
                         '[e](WIKI/page.md)\n[f](wiki/page.md#Two)\n[g]()\n[h](/etc/passwd)\n[i](wiki/page.md/x)\n'
                         '<img src="gone.png">\n\n[r]: gone-too.md\n',
            'wiki/page.md': '# Page\n## Two\n',
        })
        self.assertEqual(len(got), 11, got)
        text = '\n'.join(got)
        for needle in ("README.md:2: link to 'missing.md': missing.md is not a file",
                       'README.md:3:', '#nope', "README.md:5: link to '../outside.md': points outside the repository",
                       'README.md:6:', 'WIKI/page.md is not a file',       # GitHub's paths are case-sensitive
                       'README.md:7:', 'has the anchor #Two',              # and so are its anchors
                       'README.md:8:', 'empty target', 'README.md:9:', 'etc/passwd is not a file',
                       'README.md:11:', 'gone.png', 'README.md:13:', 'gone-too.md'):
            self.assertIn(needle, text)

    def test_which_files_are_docs(self) -> None:
        self.assertTrue(is_doc('wiki/dev/page.md'))
        self.assertTrue(is_doc('tests/fuzz/README.md'))
        self.assertTrue(is_doc('.github/PULL_REQUEST_TEMPLATE.md'))
        self.assertFalse(is_doc('examples/office/readme-lure.md'))
        self.assertFalse(is_doc('tests/fixtures/x/sample.md'))
        self.assertFalse(is_doc('vendor/lib/README.md'))
        self.assertFalse(is_doc('tools/node_modules/pkg/README.md'))
        self.assertFalse(is_doc('.pi/HANDOFF.md'))
        self.assertFalse(is_doc('notes.txt'))
        self.assertEqual(self.check({
            'README.md': 'ok\n',
            'examples/sample.md': '[a](nowhere.md)\n',
            'vendor/README.md': '[a](nowhere.md)\n',
            'node_modules/x/README.md': '[a](nowhere.md)\n',
            'dist/notes.md': '[a](nowhere.md)\n',
            '.pi/HANDOFF.md': '[a](nowhere.md)\n',
        }), [])

    def test_markdown_under_docs_fails(self) -> None:
        got = self.check({'README.md': 'ok\n', 'docs/guide.md': '# Guide\n', 'docs/CNAME': 'x\n',
                          'docs/deep/Other.MD': 'x\n'})
        self.assertEqual(len(got), 2, got)
        self.assertIn('docs/guide.md: a Markdown file under docs/ is published with the app', got[1])

    def test_unreadable_docs(self) -> None:
        root = _tree({'README.md': '[a](wiki/bad.md#x) [b](wiki/big.md)\n', 'wiki/bad.md': b'\xff\xfe\x00#',
                      'wiki/big.md': '# big\n' + 'x' * (1024 * 1024), 'target.md': '# secret\n'})
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        try:
            os.symlink(os.path.join(root, 'target.md'), os.path.join(root, 'wiki', 'link.md'))
        except OSError:
            self.skipTest('no symlinks here')
        text = '\n'.join(check_doc_links(root))
        self.assertIn('wiki/bad.md: is not UTF-8', text)
        self.assertIn('wiki/big.md: is larger than 1024 KiB', text)
        self.assertIn('wiki/link.md: is a symbolic link', text)

    def test_only_files_git_would_hold_are_targets(self) -> None:
        if shutil.which('git') is None:
            self.skipTest('git not installed')
        root = _tree({
            '.gitignore': 'docs/index.html\nscratch/\n',
            'README.md': '[built](docs/index.html) [new](wiki/new.md) [old](wiki/old.md)\n',
            'docs/index.html': '<html>',
            'wiki/old.md': '# Old\n',
            'wiki/new.md': '# New, not added yet\n[a](../scratch/plan.md)\n',
            'scratch/plan.md': '[a](nowhere.md)\n',
        })
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        subprocess.run(['git', 'init', '-q', root], check=True, env=env, capture_output=True)
        subprocess.run(['git', '-C', root, 'add', 'README.md', 'wiki/old.md', '.gitignore'],
                       check=True, env=env, capture_output=True)
        got = check_doc_links(root)
        # The build output and the ignored folder are on disk, but not in a
        # clone; the page nobody has added yet is checked like the others.
        self.assertEqual(len(got), 2, got)
        self.assertIn("README.md:1: link to 'docs/index.html': docs/index.html is not a file of the checkout", got[0])
        self.assertIn("wiki/new.md:2: link to '../scratch/plan.md'", got[1])


class TestHostile(unittest.TestCase):
    """Input built to make a scanner slow or wrong. A scanner with a quadratic
    step needs minutes for one of these; this one needs a fraction of a
    second, and the limit is loose so that a loaded machine does not fail it."""

    LIMIT_S = 30.0
    N = 200_000

    def run_case(self, text: str) -> Doc:
        t0 = time.perf_counter()
        doc = Doc(text)
        self.assertLess(time.perf_counter() - t0, self.LIMIT_S, text[:40])
        return doc

    def test_runs_that_never_close(self) -> None:
        n = self.N
        for text in (
            '[' * n, ']' * n, '[a](' * (n // 4), '[](a' * (n // 4), '[![' * (n // 3),
            '[a](' + '(' * n, '`' * n, '` a ``' * (n // 6), '<a ' * (n // 3), '<a ' * (n // 3) + '>',
            '<!--' * (n // 4), '[a](b "' * (n // 7), '[a](<' * (n // 5), '[a][' * (n // 4),
            '\\[' * (n // 2), '#' * n, '> ' * (n // 2), '- ' * (n // 2), '*' * n, '_a' * (n // 2),
            ' '.join('`' * k for k in range(1, 630)),
            '[a](<' * (n // 5) + '>', ('[a](<' * 800 + '>') * (n // 4001),
            '<1 ' * (n // 3) + '>', ('<1' * 2000 + '>') * (n // 4001),
            ('<a href' + ' ' * 4000 + '>') * (n // 4010),
        ):
            self.assertEqual(self.run_case(text).links, [])

    def test_many_real_things(self) -> None:
        n = self.N
        self.assertEqual(len(self.run_case('[a](b.md#c) ' * (n // 12)).links), n // 12)
        self.assertEqual(len(self.run_case('|' + ' [a](b) |' * (n // 9)).links), n // 9)
        self.assertEqual(len(self.run_case('# a\n' * (n // 4)).anchors), n // 4)
        self.assertEqual(len(self.run_case('a\n=\n' * (n // 4)).anchors), n // 4)
        # Headings that take the suffixes a repeated heading would get.
        text = ''.join(f'# a-{k}\n' for k in range(1, 20000)) + '# a\n' * 20000
        self.assertEqual(len(self.run_case(text).anchors), 39999)
        doc = self.run_case('[a](b "' * (n // 7) + '")')
        self.assertEqual(len(doc.links), 1)
        # Image brackets left open stay open under every link that follows.
        doc = self.run_case('![' * (n // 4) + '[a](b) ' * (n // 14))
        self.assertEqual(len(doc.links), n // 14)

    def test_a_link_does_not_hide(self) -> None:
        # A broken link is still found after text that opens what never closes.
        for prefix in ('` ', '``` not a fence', '<a ', 'x <!-- ', '[', '![', '[a](', '[a](<', '[a](b "', '\\', '<'):
            doc = Doc(prefix * 50 + '\n\nnext paragraph [x](broken.md)\n')
            self.assertIn('broken.md', [d for _l, d in doc.links], prefix)
        # Nor in the same paragraph, where nothing before it can pair with what follows.
        for prefix in ('[', '![', '[a](', '\\\\', '<', '*', '_', '# ', '> ', '- ', '|'):
            doc = Doc(prefix * 50 + ' [x](broken.md)\n')
            self.assertIn('broken.md', [d for _l, d in doc.links], prefix)

    def test_what_is_not_rendered_is_not_checked(self) -> None:
        # A fence or a comment block that never closes runs to the end of the
        # file on GitHub too: what follows is shown as code, or not at all.
        for opener in ('`' * 50, '~~~', '<!--'):
            doc = Doc(opener + '\n\n# not a heading\n[x](not-a-link.md)\n')
            self.assertEqual((doc.links, doc.anchors), ([], set()), opener)

    def test_a_heading_cannot_be_forged_from_code(self) -> None:
        doc = Doc('```\n# fake\n```\n`# also fake`\n    # indented code\n<!-- # comment -->\n[x](#fake)\n')
        self.assertEqual(doc.anchors, set())


if __name__ == '__main__':
    unittest.main()
