#!/usr/bin/env python3
"""Unit tests for the Wiki tab's builder, its gate and the publisher."""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import publish_wiki  # noqa: E402
from build.gates.doc_links import Doc  # noqa: E402
from build.gates.doc_wiki import check_doc_wiki  # noqa: E402
from build.wiki_tree import (  # noqa: E402
    INPUTS, ROOT_INDEX, build_tree, check_tree, reserved, wiki_key, wiki_name,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIKI = 'https://github.com/Loupe-tools/Loupe/wiki'
BLOB = 'https://github.com/Loupe-tools/Loupe/blob/main'
SHA = '0123456789abcdef0123456789abcdef01234567'


def crumb(index: str) -> str:
    return f'[Loupe wiki](../README.md) › [{index}](../../{index})'


def page(title: str, index: str, body: str = '') -> str:
    return f'# {title}\n\n{crumb(index)}\n\n{body}'


def good() -> dict:
    """A small checkout that publishes."""
    return {
        'FEATURES.md': '# Features\n\n[a](wiki/features/alpha.md) [b](wiki/features/beta-two.md)\n\n## Formats\n',
        'SECURITY.md': '# Security\n\n[g](wiki/security/gamma.md)\n',
        'CONTRIBUTING.md': '# Contributing\n',
        'wiki/README.md': (
            '# The wiki\n\nAbout the folder: [F](../FEATURES.md), [nowhere](gone.md).\n\n'
            '## Features\n\nWhat it shows. Start page: [FEATURES.md](../FEATURES.md).\n\n'
            '- [Alpha](features/alpha.md): the first.\n'
            '- [Beta `two` and the IOC list](features/beta-two.md): the second.\n\n'
            '## Security\n\nThe policy is in [SECURITY.md](../SECURITY.md).\n\n'
            '- [Gamma](security/gamma.md): the third.\n'
        ),
        'wiki/features/alpha.md': page('Alpha', 'FEATURES.md', (
            '## One\n\n'
            '[b](beta-two.md) [b two](beta-two.md#two) [self](#one) [top](#alpha) [me](alpha.md#one)\n'
            '[home](../README.md) [group](../README.md#security) [root](../../FEATURES.md#formats)\n'
            '[file](../../src/app.js#L3) [dir](../../src/) [abs](/SECURITY.md) [ext](https://example.invalid/a.md)\n'
            '<img src="../../shots/one%20shot.png" alt="x"> ![i](../../shots/one%20shot.png) `[code](gone.md)`\n\n'
            '[ref]: ../security/gamma.md "titled"\n'
        )),
        'wiki/features/beta-two.md': page('Beta `two`', 'FEATURES.md', '## Two\n\ntext\n\n\n'),
        'wiki/security/gamma.md': page('Gamma', 'SECURITY.md', '| [a](../features/alpha.md#one) | `x` |\n|---|---|\n'),
        'src/app.js': '//\n',
        'shots/one shot.png': b'\x89PNG',
    }


def make_tree(files: dict) -> str:
    root = tempfile.mkdtemp(prefix='loupe-doc-wiki-')
    for rel, content in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, bytes):
            with open(path, 'wb') as fh:
                fh.write(content)
        else:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(content)
    return root


class _Case(unittest.TestCase):
    def tree(self, files: dict) -> str:
        root = make_tree(files)
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def problems(self, change: dict, drop: tuple = ()) -> list[str]:
        files = good()
        files.update(change)
        for rel in drop:
            del files[rel]
        return check_doc_wiki(self.tree(files))

    def one(self, change: dict, *needles: str, drop: tuple = ()) -> None:
        got = self.problems(change, drop)
        self.assertEqual(len(got), 1, got)
        for needle in needles:
            self.assertIn(needle, got[0])


class TestLiveTree(unittest.TestCase):
    def test_live_tree_clean(self) -> None:
        self.assertEqual(check_doc_wiki(), [])

    def test_what_is_built(self) -> None:
        tree = build_tree(commit=SHA)
        self.assertEqual(tree.problems, [])
        self.assertEqual(build_tree(commit=SHA).files, tree.files)          # the same twice
        self.assertEqual(len(tree.pages), len(tree.sources))
        self.assertEqual(set(tree.files), {p.name + '.md' for p in tree.pages} | {'Home.md', '_Sidebar.md', '_Footer.md'})
        self.assertEqual({p.folder for p in tree.pages}, set(ROOT_INDEX))
        for name, text in tree.files.items():
            doc = Doc(text)
            # The wiki shows a page's name as its title: the page has none of its own.
            self.assertEqual([h for h in doc.headings if h[1] == 1], [], name)
            for _line, dest in doc.links:
                self.assertTrue(dest.startswith(('https://', 'http://', 'mailto:', '#')), (name, dest))
        self.assertNotIn('Start page', tree.files['Home.md'])
        self.assertIn(f'/commit/{SHA})', tree.files['_Footer.md'])
        for p in tree.pages:
            self.assertIn(f'({WIKI}/{p.name})', tree.files['_Sidebar.md'])
            self.assertIn(f'({WIKI}/{p.name})', tree.files['Home.md'])
            self.assertTrue(tree.files[p.name + '.md'].startswith(f'[Loupe wiki]({WIKI}) › [{p.group}]({WIKI}#'))

    def test_the_workflow(self) -> None:
        with open(os.path.join(REPO, '.github', 'workflows', 'wiki.yml'), encoding='utf-8') as fh:
            text = fh.read()
        # It runs on a change to what the tree is built from…
        for path in INPUTS:
            self.assertIn(f"- '{path}/**'" if path == 'wiki' else f"- '{path}'", text)
            self.assertTrue(os.path.exists(os.path.join(REPO, path)), path)
        # …publishes main only, from this repository only, one run at a time…
        self.assertIn('\n    branches: [main]\n', text)
        self.assertIn("\n    if: github.repository == 'Loupe-tools/Loupe' && github.ref == 'refs/heads/main'\n", text)
        self.assertIn('\nconcurrency:\n  group: wiki\n  cancel-in-progress: false\n', text)
        # …and may write in the one job only.
        self.assertIn('\npermissions:\n  contents: read\n', text)
        self.assertEqual(text.count('contents: write'), 1 + text.count('`contents: write`'))
        self.assertEqual(text.count(': write'), text.count('contents: write'))
        for line in text.split('\n'):
            if line.strip().startswith(('uses:', '- uses:')):
                self.assertRegex(line, r'uses: actions/[a-z-]+@[0-9a-f]{40} # v\d')


class TestNames(unittest.TestCase):
    def test_wiki_name(self) -> None:
        for stem, label, want in (
            ('parser-limits', 'Parser limits', 'Parser-limits'),
            ('ioc-extraction', 'IOC extraction', 'IOC-extraction'),
            ('mcp-server-security', 'The MCP server (`dist/loupe-mcp.js`)', 'MCP-server-security'),
            ('windows-and-macos', 'Windows and macOS formats', 'Windows-and-macOS'),
            ('dotnet-python-autoit-go', '.NET, Python, AutoIt and Go programs', 'Dotnet-Python-AutoIt-Go'),
            ('content-security-policy', 'Full Content-Security-Policy', 'Content-Security-Policy'),
            # The capital that starts a label is not the word's own.
            ('program-reader-limits', 'Limits on what is read from programs', 'Program-reader-limits'),
            ('contents-scan', 'The contents scan', 'Contents-scan'),
            ('x', '', 'X'),
            ('2fa-codes', '2FA codes', '2FA-codes'),
        ):
            self.assertEqual(wiki_name(stem, label), want)
            # Whatever the case, it is the same address: the wiki compares without it.
            self.assertEqual(wiki_key(wiki_name(stem, label)), stem)

    def test_wiki_key_and_reserved(self) -> None:
        self.assertEqual(wiki_key('Parser Limits'), wiki_key('parser-limits'))
        self.assertNotEqual(wiki_key('parser_limits'), wiki_key('parser-limits'))
        for name in ('home', 'Home', 'HOME', '_Sidebar', '_footer', '_new'):
            self.assertIsNotNone(reserved(name), name)
        for name in ('homes', 'at-home', 'sidebar'):
            self.assertIsNone(reserved(name), name)


class TestBuild(_Case):
    def test_good_tree(self) -> None:
        root = self.tree(good())
        self.assertEqual(check_doc_wiki(root), [])
        tree = build_tree(root, SHA)
        self.assertEqual(sorted(tree.files), ['Alpha.md', 'Beta-two.md', 'Gamma.md', 'Home.md', '_Footer.md', '_Sidebar.md'])
        self.assertEqual(tree.files['Alpha.md'], (
            f'[Loupe wiki]({WIKI}) › [Features]({WIKI}#features)\n\n'
            '## One\n\n'
            f'[b]({WIKI}/Beta-two) [b two]({WIKI}/Beta-two#two) [self](#one) [top]({WIKI}/Alpha) [me](#one)\n'
            f'[home]({WIKI}) [group]({WIKI}#security) [root]({BLOB}/FEATURES.md#formats)\n'
            f'[file]({BLOB}/src/app.js#L3) [dir](https://github.com/Loupe-tools/Loupe/tree/main/src) '
            f'[abs]({BLOB}/SECURITY.md) [ext](https://example.invalid/a.md)\n'
            '<img src="https://raw.githubusercontent.com/Loupe-tools/Loupe/main/shots/one%20shot.png" alt="x"> '
            '![i](https://raw.githubusercontent.com/Loupe-tools/Loupe/main/shots/one%20shot.png) `[code](gone.md)`\n\n'
            f'[ref]: {WIKI}/Gamma "titled"\n\n'
            f'<sub>Source: [`wiki/features/alpha.md`]({BLOB}/wiki/features/alpha.md)</sub>\n'
        ))
        self.assertEqual(tree.files['Beta-two.md'], (
            f'[Loupe wiki]({WIKI}) › [Features]({WIKI}#features)\n\n## Two\n\ntext\n\n'
            f'<sub>Source: [`wiki/features/beta-two.md`]({BLOB}/wiki/features/beta-two.md)</sub>\n'
        ))
        self.assertIn(f'| [a]({WIKI}/Alpha#one) | `x` |\n|---|---|\n', tree.files['Gamma.md'])
        home = tree.files['Home.md']
        # The text above the first group is the repository's; the home page has its own.
        self.assertNotIn('About the folder', home)
        self.assertEqual(home[home.index('## Features'):], (
            '## Features\n\nWhat it shows.\n\n'
            f'- [Alpha]({WIKI}/Alpha): the first.\n'
            f'- [Beta `two` and the IOC list]({WIKI}/Beta-two): the second.\n\n'
            f'## Security\n\nThe policy is in [SECURITY.md]({BLOB}/SECURITY.md).\n\n'
            f'- [Gamma]({WIKI}/Gamma): the third.\n'
        ))
        self.assertEqual(tree.files['_Sidebar.md'], (
            f'**[Loupe wiki]({WIKI})**\n\n'
            f'**[Features]({WIKI}#features)**\n\n- [Alpha]({WIKI}/Alpha)\n- [Beta `two` and the IOC list]({WIKI}/Beta-two)\n\n'
            f'**[Security]({WIKI}#security)**\n\n- [Gamma]({WIKI}/Gamma)\n'
        ))
        self.assertIn(f'at commit [`0123456`](https://github.com/Loupe-tools/Loupe/commit/{SHA})', tree.files['_Footer.md'])
        self.assertNotIn('commit', build_tree(root).files['_Footer.md'])
        other = build_tree(root, SHA, 'someone/fork').files
        self.assertIn('(https://github.com/someone/fork/wiki/Beta-two)', other['Alpha.md'])
        self.assertEqual(check_tree(other, 'someone/fork'), [])

    def test_anchors_follow_the_title_that_goes(self) -> None:
        # Without its title a page's second "Same" is its first: the anchor moves.
        files = good()
        files['wiki/features/alpha.md'] = page('Same', 'FEATURES.md', '## Same\n\n## Same\n\n[a](#same) [b](#same-1) [c](#same-2)\n')
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '[d](../features/alpha.md#same-2) [e](../features/alpha.md#same)\n')
        root = self.tree(files)
        self.assertEqual(check_doc_wiki(root), [])
        tree = build_tree(root)
        self.assertIn(f'[a]({WIKI}/Alpha) [b](#same) [c](#same-1)\n', tree.files['Alpha.md'])
        self.assertIn(f'[d]({WIKI}/Alpha#same-1) [e]({WIKI}/Alpha)\n', tree.files['Gamma.md'])

    def test_crlf_page(self) -> None:
        files = good()
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '[a](../features/alpha.md)\n').replace('\n', '\r\n')
        root = self.tree(files)
        self.assertEqual(check_doc_wiki(root), [])
        self.assertIn(f'[a]({WIKI}/Alpha)\r\n', build_tree(root).files['Gamma.md'])


class TestProblems(_Case):
    def test_not_listed_or_not_indexed(self) -> None:
        new = {'wiki/security/delta.md': page('Delta', 'SECURITY.md')}
        got = self.problems(new)
        self.assertEqual(len(got), 2, got)
        self.assertIn('wiki/security/delta.md: not listed in wiki/README.md; add a line '
                      '"- [Title](security/delta.md): what the page holds."', got[0])
        self.assertIn('wiki/security/delta.md: not linked from SECURITY.md', got[1])
        readme = good()['wiki/README.md'] + '- [Delta](security/delta.md): the fourth.\n'
        self.one({**new, 'wiki/README.md': readme}, 'not linked from SECURITY.md')
        self.one({**new, 'SECURITY.md': '[g](wiki/security/gamma.md) [d](wiki/security/delta.md)\n'}, 'not listed in wiki/README.md')
        # A mention that is not the bullet's link lists nothing.
        readme = good()['wiki/README.md'] + '- See also [Delta](security/delta.md).\n\nAnd [Delta](security/delta.md).\n'
        self.one({**new, 'SECURITY.md': '[g](wiki/security/gamma.md) [d](wiki/security/delta.md)\n', 'wiki/README.md': readme},
                 'not listed in wiki/README.md')

    def test_names(self) -> None:
        self.one({'wiki/security/alpha.md': page('Alpha again', 'SECURITY.md')},
                 'wiki/security/alpha.md: on the wiki this is the same page as wiki/features/alpha.md')
        self.one({'wiki/features/home.md': page('Home', 'FEATURES.md')}, 'wiki/features/home.md: the name "home" is the wiki\'s landing page')
        self.one({'wiki/features/_sidebar.md': page('S', 'FEATURES.md')}, 'the name "_sidebar" starts with "_"')
        for bad in ('Caps.md', 'under_score.md', 'two words.md', 'dot.ted.md', 'trailing-.md', 'page.markdown', 'é.md'):
            self.one({f'wiki/features/{bad}': page('Bad', 'FEATURES.md')},
                     f'wiki/features/{bad}: a page is named in lower-case words joined by "-"')
        for bad in ('wiki/features/sub/deep.md', 'wiki/loose.md', 'wiki/other/page.md'):
            self.one({bad: page('Bad', 'FEATURES.md')}, f'{bad}: a page is a file of wiki/features/, wiki/security/, wiki/dev/')

    def test_page_shape(self) -> None:
        self.one({'wiki/security/gamma.md': f'\n# Gamma\n\n{crumb("SECURITY.md")}\n'}, 'wiki/security/gamma.md:1: a page starts with its "# Title"')
        self.one({'wiki/security/gamma.md': f'Gamma\n=====\n\n{crumb("SECURITY.md")}\n'}, 'wiki/security/gamma.md:1:')
        self.one({'wiki/security/gamma.md': '# Gamma\n\ntext\n'}, 'wiki/security/gamma.md:3: after the title and an empty line a page has its breadcrumb',
                 crumb('SECURITY.md'))
        self.one({'wiki/security/gamma.md': page('Gamma', 'FEATURES.md')}, 'wiki/security/gamma.md:3:')
        self.one({'wiki/security/gamma.md': '# Gamma\n'}, 'wiki/security/gamma.md:3:')
        self.one({'wiki/security/gamma.md': b'# Gamma \xff\n'}, 'wiki/security/gamma.md: is not UTF-8')

    def test_links_with_no_place(self) -> None:
        for link, said in (
            ('[x](missing.md)', "wiki/security/gamma.md:5: link to 'missing.md': wiki/security/missing.md is not a file of the checkout"),
            ('[x](../features/alpha.md#nope)', 'no heading in wiki/features/alpha.md has the anchor #nope'),
            ('[x](#nope)', 'no heading in wiki/security/gamma.md has the anchor #nope'),
            ('[x](../../FEATURES.md#nope)', 'no heading in FEATURES.md has the anchor #nope'),
            ('[x](../README.md#the-wiki-1)', 'no heading in wiki/README.md has the anchor #the-wiki-1'),
            ('[x](../../../outside.md)', 'points outside the repository'),
            ('[x](../features/alpha.md?plain=1)', 'a "?query" has no place on the wiki'),
            ('[x]()', 'empty target'),
            ('![x](../features/alpha.md)', 'a page cannot be shown as an image'),
            ('<img src="../../shots/gone.png">', 'shots/gone.png is not a file of the checkout'),
            ('[x](../../src/#frag)', 'src is not a file of the checkout'),
            ('[x]: ../features/gone.md', 'wiki/features/gone.md is not a file of the checkout'),
        ):
            self.one({'wiki/security/gamma.md': page('Gamma', 'SECURITY.md', link + '\n')}, said)
        # On the home page too, and each one is said.
        readme = good()['wiki/README.md'] + '\n[x](gone.md) [y](features/alpha.md#nope)\n'
        got = self.problems({'wiki/README.md': readme})
        self.assertEqual(len(got), 2, got)
        self.assertIn("wiki/README.md:18: link to 'gone.md'", got[0])

    def test_the_list(self) -> None:
        readme = good()['wiki/README.md']
        self.one({'wiki/README.md': readme + '- [Alpha again](features/alpha.md): twice.\n'},
                 'wiki/README.md:17: wiki/features/alpha.md is already listed on line 9')
        self.one({'wiki/README.md': readme.replace('- [Gamma](security/gamma.md): the third.\n', '')
                  .replace('## Security', '- [Gamma](security/gamma.md): the third.\n\n## Security')},
                 'wiki/security/gamma.md is listed under "Features", but', 'a group is one folder')
        self.one({'wiki/README.md': readme.replace('## Features', '- [Alpha](features/alpha.md): early.\n\n## Features', 1)
                  .replace('- [Alpha](features/alpha.md): the first.\n', '')},
                 'wiki/README.md:5: wiki/features/alpha.md is listed above the first "## Group" heading')
        got = self.problems({}, drop=('wiki/README.md',))
        self.assertIn('wiki/README.md: not found', got[0])
        got = self.problems({'wiki/README.md': '# The wiki\n\n- [Alpha](features/alpha.md)\n'})
        self.assertIn('wiki/README.md: no "## Group" heading', got[0])
        got = self.problems({}, drop=('FEATURES.md',))
        self.assertIn('FEATURES.md: cannot be read', got[-1])
        self.assertIn('it is the index of the pages under wiki/features/', got[-1])


class TestCheckTree(unittest.TestCase):
    def test_reads_the_built_files_back(self) -> None:
        files = {
            'Home.md': f'## Group\n\n[a]({WIKI}/Alpha) [b]({WIKI}/Alpha#one) [c]({WIKI}#group) [d]({WIKI}/) [e](#group)\n',
            'Alpha.md': f'## One\n\n[h]({WIKI}) [x](https://example.invalid/wiki/Nope) [w](https://github.com/Loupe-tools/Loupe/wikis) [p](//example.invalid/x)\n',
            '_Sidebar.md': f'[a]({WIKI}/Alpha)\n',
            '_Footer.md': 'text\n',
        }
        self.assertEqual(check_tree(files), [])
        for name, link, said in (
            ('Alpha.md', f'[x]({WIKI}/Beta)', 'Alpha.md:5: link to'),
            ('Alpha.md', f'[x]({WIKI}/Beta)', 'the tree has no page "Beta"'),
            ('Alpha.md', f'[x]({WIKI}/alpha)', 'the tree has no page "alpha"'),
            ('Alpha.md', f'[x]({WIKI}/Alpha/One)', 'the tree has no page "Alpha/One"'),
            ('Alpha.md', f'[x]({WIKI}/_Sidebar)', 'the tree has no page "_Sidebar"'),
            ('Alpha.md', f'[x]({WIKI}/Alpha#two)', 'no heading of Alpha.md has the anchor #two'),
            ('Alpha.md', f'[x]({WIKI}#one)', 'no heading of Home.md has the anchor #one'),
            ('Alpha.md', '[x](#two)', 'no heading of the published page has the anchor #two'),
            ('Alpha.md', '[x](Home)', 'a relative link was left'),
            ('Alpha.md', '<a href="../wiki/Home">x</a>', 'a relative link was left'),
            ('_Sidebar.md', '[x](#one)', '_Sidebar.md is shown on every page'),
        ):
            changed = dict(files)
            changed[name] = files[name] + '\n' + link + '\n'
            got = check_tree(changed)
            self.assertEqual(len(got), 1, (link, got))
            self.assertIn(said, got[0])
        got = check_tree({**files, 'alpha.md': 'x\n'})
        self.assertEqual(len(got), 1, got)
        self.assertIn('on the wiki this is the same page as', got[0])


class TestHostile(_Case):
    """Pages built to make the builder slow. Each is at the size limit of a
    doc; the limit is loose so that a loaded machine does not fail it."""

    LIMIT_S = 30.0

    def timed(self, files: dict) -> list[str]:
        root = self.tree(files)
        t0 = time.perf_counter()
        got = check_doc_wiki(root)
        self.assertLess(time.perf_counter() - t0, self.LIMIT_S)
        return got

    def test_a_line_of_links(self) -> None:
        # One line as long as a doc may be, every link replaced by a longer one.
        n = 1_000_000
        files = good()
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '[a](../features/alpha.md) ' * (n // 26) + '\n')
        root = self.tree(files)
        t0 = time.perf_counter()
        tree = build_tree(root)
        self.assertLess(time.perf_counter() - t0, self.LIMIT_S)
        self.assertEqual(tree.problems, [])
        self.assertEqual(tree.files['Gamma.md'].count(f'[a]({WIKI}/Alpha) '), n // 26)
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '[a](gone.md) ' * (n // 13) + '\n')
        self.assertEqual(len(self.timed(files)), n // 13)

    def test_headings_and_a_long_list(self) -> None:
        files = good()
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '## Same\n' * 20_000 + '[a](#same-19999)\n')
        self.assertEqual(self.timed(files), [])
        files = good()
        files['wiki/README.md'] += ''.join(f'- [P{k}](security/p{k}.md): x.\n' for k in range(8_000))
        got = self.timed(files)
        self.assertEqual(len(got), 8_000)
        self.assertIn('security/p0.md', got[0])
        files = good()
        files['wiki/README.md'] += '- [Gamma](security/gamma.md): again.\n' * 8_000
        self.assertEqual(len(self.timed(files)), 8_000)

    def test_what_never_closes(self) -> None:
        n = 60_000
        for flood in ('[' * n, '[a](' * (n // 4), '`' * n, '<a ' * (n // 3), '- [' * (n // 3), '](' * (n // 2)):
            for target in ('wiki/security/gamma.md', 'wiki/README.md'):
                files = good()
                files[target] += '\n' + flood + '\n'
                self.assertEqual(self.timed(files), [], flood[:8])

    def test_text_that_looks_like_the_builders_own(self) -> None:
        # A page's text cannot write the sidebar, name another page or leave the wiki's folder.
        files = good()
        for line in ('- [G](https://example.invalid/) [Gamma](security/gamma.md)',
                     '- [<a href="https://example.invalid/">G</a>](security/gamma.md)',
                     '- [G](javascript:alert(1))](security/gamma.md)',
                     '-[Gamma](security/gamma.md)', '  - [Gamma](security/gamma.md)', '- `[Gamma](security/gamma.md)`'):
            files = good()
            files['wiki/README.md'] = files['wiki/README.md'].replace('- [Gamma](security/gamma.md)', line)
            got = check_doc_wiki(self.tree(files))
            self.assertEqual(len(got), 1, (line, got))
            self.assertIn('wiki/security/gamma.md: not listed', got[0])     # that line lists nothing
        files = good()
        files['wiki/security/gamma.md'] = page('Gamma', 'SECURITY.md', '[up](../../../../etc/passwd) [abs](/../x) [enc](..%2F..%2F..%2Fx)\n')
        self.assertEqual(len(check_doc_wiki(self.tree(files))), 3)


def _git(cwd: str, *args: str) -> str:
    return subprocess.run(['git', '-C', cwd, *args], check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipIf(shutil.which('git') is None, 'git not installed')
class TestPublish(_Case):
    def setUp(self) -> None:
        # No signing, hooks or identity of the machine's own.
        self._env = {k: os.environ.get(k) for k in ('GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM')}
        os.environ['GIT_CONFIG_GLOBAL'] = os.environ['GIT_CONFIG_SYSTEM'] = os.devnull
        self.addCleanup(self._restore)
        self.base = tempfile.mkdtemp(prefix='loupe-wiki-publish-')
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        # A wiki repository with one page saved in the browser, and a clone of it.
        self.remote = os.path.join(self.base, 'Repo.wiki.git')
        seed = os.path.join(self.base, 'seed')
        _git(self.base, 'init', '-q', '-b', 'master', seed)
        self._identity(seed)
        with open(os.path.join(seed, 'Home.md'), 'w', encoding='utf-8') as fh:
            fh.write('Welcome!\n')
        os.makedirs(os.path.join(seed, 'old', 'deep'))
        for rel in ('Stale-page.md', 'old/deep/file.md', '.hidden'):
            with open(os.path.join(seed, rel), 'w', encoding='utf-8') as fh:
                fh.write('by hand\n')
        _git(seed, 'add', '-A')
        _git(seed, 'commit', '-q', '-m', 'by hand')
        _git(self.base, 'clone', '-q', '--bare', seed, self.remote)
        self.clone = os.path.join(self.base, 'clone')
        _git(self.base, 'clone', '-q', self.remote, self.clone)
        self._identity(self.clone)
        self.root = self.tree(good())

    def _restore(self) -> None:
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _identity(self, repo: str) -> None:
        _git(repo, 'config', 'user.name', 'A Test')
        _git(repo, 'config', 'user.email', 'test@example.invalid')

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = publish_wiki.main(['--root', self.root, *argv])
            except SystemExit as exit_:
                rc = exit_.code
        return rc, out.getvalue() + err.getvalue()

    def test_sync_replaces_commits_once_and_pushes(self) -> None:
        rc, said = self.run_cli('--sync', self.clone, '--commit', SHA, '--push')
        self.assertEqual(rc, 0, said)
        self.assertIn('3 pages, 6 files', said)
        self.assertIn('committed', said)
        want = sorted(build_tree(self.root, SHA).files)
        self.assertEqual(sorted(n for n in os.listdir(self.clone) if n != '.git'), want)
        # What was there by hand is gone, on the remote too, and the commit names its source.
        self.assertEqual(sorted(_git(self.remote, 'ls-tree', '-r', '--name-only', 'master').split('\n')), want)
        self.assertIn(f'Publish wiki/ at {SHA}', _git(self.remote, 'log', '-1', '--format=%B', 'master'))
        self.assertEqual(_git(self.remote, 'rev-list', '--count', 'master'), '2')
        # The same again: nothing to commit.
        rc, said = self.run_cli('--sync', self.clone, '--commit', SHA, '--push')
        self.assertEqual(rc, 0, said)
        self.assertIn('nothing changed, nothing committed', said)
        self.assertEqual(_git(self.remote, 'rev-list', '--count', 'master'), '2')
        # A page that is no longer built disappears; a clone left behind catches up first.
        other = os.path.join(self.base, 'other')
        _git(self.base, 'clone', '-q', self.remote, other)
        self._identity(other)
        with open(os.path.join(self.root, 'wiki', 'README.md'), encoding='utf-8') as fh:
            readme = fh.read()
        with open(os.path.join(self.root, 'wiki', 'README.md'), 'w', encoding='utf-8') as fh:
            fh.write(readme.replace('- [Beta `two` and the IOC list](features/beta-two.md): the second.\n', ''))
        os.remove(os.path.join(self.root, 'wiki', 'features', 'beta-two.md'))
        with open(os.path.join(self.root, 'wiki', 'features', 'alpha.md'), 'w', encoding='utf-8') as fh:
            fh.write(page('Alpha', 'FEATURES.md', '## One\n'))
        with open(os.path.join(self.root, 'FEATURES.md'), 'w', encoding='utf-8') as fh:
            fh.write('[a](wiki/features/alpha.md)\n')
        rc, said = self.run_cli('--sync', other, '--commit', SHA[::-1], '--push')
        self.assertEqual(rc, 0, said)
        self.assertNotIn('Beta-two.md', _git(self.remote, 'ls-tree', '-r', '--name-only', 'master'))
        rc, said = self.run_cli('--sync', self.clone, '--commit', SHA[::-1], '--push')
        self.assertEqual(rc, 0, said)
        self.assertIn('nothing changed', said)
        self.assertEqual(_git(self.remote, 'rev-list', '--count', 'master'), '3')

    def test_sync_without_push_uses_no_remote(self) -> None:
        shutil.rmtree(self.remote)
        rc, said = self.run_cli('--sync', self.clone, '--commit', SHA)
        self.assertEqual(rc, 0, said)
        self.assertEqual(_git(self.clone, 'rev-list', '--count', 'HEAD'), '2')
        rc, said = self.run_cli('--sync', self.clone, '--commit', SHA, '--push')
        self.assertEqual(rc, 1, said)

    def test_nothing_is_written_when_a_link_has_no_place(self) -> None:
        with open(os.path.join(self.root, 'wiki', 'security', 'gamma.md'), 'a', encoding='utf-8') as fh:
            fh.write('\n[x](gone.md)\n')
        before = _git(self.clone, 'rev-parse', 'HEAD')
        out = os.path.join(self.base, 'out')
        for argv in (['--sync', self.clone, '--commit', SHA, '--push'], ['--out', out], []):
            rc, said = self.run_cli(*argv)
            self.assertEqual(rc, 1, said)
            self.assertIn("wiki/security/gamma.md:8: link to 'gone.md'", said)
        self.assertEqual(_git(self.clone, 'rev-parse', 'HEAD'), before)
        self.assertTrue(os.path.exists(os.path.join(self.clone, 'Stale-page.md')))
        self.assertFalse(os.path.exists(out))

    def test_sync_refuses_what_is_not_a_wiki_clone(self) -> None:
        plain = os.path.join(self.base, 'plain')
        os.makedirs(plain)
        rc, said = self.run_cli('--sync', plain, '--commit', SHA)
        self.assertEqual(rc, 1)
        self.assertIn('is not a clone of the wiki repository', said)
        # A clone of some other repository keeps its files.
        code = os.path.join(self.base, 'code.git')
        _git(self.base, 'clone', '-q', '--bare', self.remote, code)
        work = os.path.join(self.base, 'work')
        _git(self.base, 'clone', '-q', code, work)
        rc, said = self.run_cli('--sync', work, '--commit', SHA)
        self.assertEqual(rc, 1)
        self.assertIn('not a wiki repository', said)
        self.assertTrue(os.path.exists(os.path.join(work, 'Stale-page.md')))
        # Nor is the checkout itself replaced, whatever its origin is called.
        _git(self.root, 'init', '-q')
        _git(self.root, 'remote', 'add', 'origin', self.remote)
        rc, said = self.run_cli('--sync', self.root, '--commit', SHA)
        self.assertEqual(rc, 1)
        self.assertIn('is the checkout the wiki is built from', said)
        self.assertTrue(os.path.exists(os.path.join(self.root, 'wiki', 'README.md')))
        for argv in (['--push'], ['--sync', self.clone, '--out', plain], ['--sync', self.clone, '--commit', 'abc']):
            self.assertEqual(self.run_cli(*argv)[0], 2, argv)

    def test_source_commit(self) -> None:
        # Not a git checkout: no commit to name, so nothing to sync.
        self.assertEqual(publish_wiki.source_commit(self.root), (None, None))
        rc, said = self.run_cli('--sync', self.clone)
        self.assertEqual(rc, 1)
        self.assertIn('the source commit is not known', said)
        _git(self.root, 'init', '-q')
        self._identity(self.root)
        os.makedirs(os.path.join(self.root, 'scripts'))
        _git(self.root, 'add', '-A')
        _git(self.root, 'commit', '-q', '-m', 'pages')
        pages = _git(self.root, 'rev-parse', 'HEAD')
        with open(os.path.join(self.root, 'src', 'app.js'), 'w', encoding='utf-8') as fh:
            fh.write('// later\n')
        _git(self.root, 'commit', '-q', '-am', 'code')
        # The commit that last changed the pages, not the one after it.
        self.assertEqual(publish_wiki.source_commit(self.root), (pages, None))
        rc, said = self.run_cli('--sync', self.clone)
        self.assertEqual(rc, 0, said)
        self.assertIn(f'Publish wiki/ at {pages}', _git(self.clone, 'log', '-1', '--format=%B'))
        with open(os.path.join(self.clone, '_Footer.md'), encoding='utf-8') as fh:
            self.assertIn(pages, fh.read())
        # Pages that differ from the commit are not published under its name.
        with open(os.path.join(self.root, 'wiki', 'security', 'gamma.md'), 'a', encoding='utf-8') as fh:
            fh.write('\nmore\n')
        commit, note = publish_wiki.source_commit(self.root)
        self.assertEqual(commit, pages)
        self.assertIn('uncommitted changes', note)
        rc, said = self.run_cli('--sync', self.clone)
        self.assertEqual(rc, 1)
        self.assertIn('commit first', said)
        self.assertEqual(self.run_cli()[0], 0)

    def test_out_folder(self) -> None:
        out = os.path.join(self.base, 'out')
        rc, said = self.run_cli('--out', out, '--commit', SHA)
        self.assertEqual(rc, 0, said)
        want = build_tree(self.root, SHA).files
        got = {}
        for name in os.listdir(out):
            with open(os.path.join(out, name), encoding='utf-8', newline='') as fh:
                got[name] = fh.read()
        self.assertEqual(got, want)
        # Again into the same folder: a file of the last run that is no longer built goes.
        with open(os.path.join(out, 'Old-page.md'), 'w', encoding='utf-8') as fh:
            fh.write('x\n')
        self.assertEqual(self.run_cli('--out', out, '--commit', SHA)[0], 0)
        self.assertEqual(sorted(os.listdir(out)), sorted(want))
        # A folder that holds anything else is left alone.
        for held in ('notes.txt', 'page.md'):
            other = os.path.join(self.base, 'other-' + held)
            os.makedirs(other)
            with open(os.path.join(other, held), 'w', encoding='utf-8') as fh:
                fh.write('mine\n')
            rc, said = self.run_cli('--out', other, '--commit', SHA)
            self.assertEqual(rc, 1)
            self.assertIn('not a previous output', said)
            self.assertEqual(os.listdir(other), [held])


if __name__ == '__main__':
    unittest.main()
