#!/usr/bin/env python3
"""Unit tests for the doc size gate (README.md stays a front page)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.gates.doc_size import (  # noqa: E402
    DOC_CAPS,
    WIKI_PENDING,
    DocCap,
    advice,
    capped_files,
    check_doc,
    check_doc_size,
    count_words,
    measure,
    split_blocks,
)

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CAP = DocCap('README.md', 2000, 12, 'FEATURES.md')
WALL = ' '.join(['word'] * 13)   # one over CAP's block cap
FITS = ' '.join(['word'] * 12)


def violations(text: str, cap: DocCap = CAP) -> list[str]:
    return check_doc(cap, text.encode('utf-8'))


def kinds(text: str) -> list[tuple[int, str, int]]:
    """(line, kind, words) of each block that has words."""
    blocks, _open = split_blocks(text)
    return [(b.line, b.kind, count_words(b.text)) for b in blocks if count_words(b.text)]


class TestDocSizeGate(unittest.TestCase):
    def test_live_tree_clean(self) -> None:
        self.assertEqual(check_doc_size(), [])

    def test_readme_is_capped(self) -> None:
        rows = {cap.path: cap for cap in DOC_CAPS}
        self.assertIn('README.md', rows)
        readme = rows['README.md']
        # AGENTS.md § Commits and docs states the rule with the same numbers.
        agents = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'AGENTS.md')
        with open(agents, encoding='utf-8') as fh:
            text = ' '.join(fh.read().split())
        for said in ('`doc-size` gate', f'{readme.max_block_words} words', f'{readme.max_bytes:,} bytes'):
            self.assertTrue(said in text, f'AGENTS.md does not say {said!r}')

    def test_root_indexes_are_capped(self) -> None:
        # The reference is pages under wiki/; the three root docs index them.
        rows = {cap.path: cap for cap in DOC_CAPS}
        for path in ('FEATURES.md', 'SECURITY.md', 'CONTRIBUTING.md'):
            self.assertIn(path, rows)
            cap = rows[path].max_bytes
            self.assertIsNotNone(cap, f'{path} has no byte cap')
            self.assertLess(cap, 16 * 1024, f'{path} is an index: its text belongs on pages under wiki/')

    def test_wiki_pages_are_capped(self) -> None:
        # One row caps every page; the writing guide and AGENTS.md state its numbers.
        rows = [cap for cap in DOC_CAPS if cap.path.startswith('wiki/') and '*' in cap.path]
        self.assertEqual(len(rows), 1)
        cap = rows[0]
        self.assertTrue(capped_files(cap), 'the pattern caps no page')
        for doc in ('wiki/dev/writing-docs.md', 'AGENTS.md'):
            with open(os.path.join(_REPO, doc), encoding='utf-8') as fh:
                text = ' '.join(fh.read().split())
            for said in (f'{cap.max_block_words}', f'{cap.max_bytes:,} bytes'):
                self.assertTrue(said in text, f'{doc} does not say {said!r}')
        self.assertIn('wiki/dev/writing-docs.md', advice(cap))

    def test_pending_pages_exist_and_only_shrink(self) -> None:
        # A page leaves WIKI_PENDING when it is rewritten; a name that is no page is stale.
        cap = next(c for c in DOC_CAPS if c.path.startswith('wiki/') and '*' in c.path)
        pages = set(capped_files(cap, pending=frozenset()))
        stale = sorted(WIKI_PENDING - pages)
        self.assertEqual(stale, [], 'WIKI_PENDING names files that are not pages: remove them')
        self.assertLessEqual(len(WIKI_PENDING), 0, 'no page is added to WIKI_PENDING: write it for a reader')
        self.assertEqual(set(capped_files(cap)), pages - WIKI_PENDING)

    def test_pattern_row_names_the_file_and_skips_pending(self) -> None:
        cap = DocCap('wiki/*/*.md', 2000, 12, '', 'shorten it')
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'wiki', 'dev'))
            for name in ('a.md', 'b.md', 'c.md'):
                with open(os.path.join(tmp, 'wiki', 'dev', name), 'w', encoding='utf-8') as fh:
                    fh.write(f'# T\n\n- {FITS if name == "c.md" else WALL}\n')
            with open(os.path.join(tmp, 'wiki', 'README.md'), 'w', encoding='utf-8') as fh:
                fh.write(f'- {WALL}\n')   # not a page: one level up
            out = check_doc_size(tmp, (cap,), frozenset({'wiki/dev/b.md'}))
            everything = check_doc_size(tmp, (cap,), frozenset())
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith('wiki/dev/a.md:3: bullet of 13 words'), out[0])
        self.assertEqual([v.split(':')[0] for v in everything], ['wiki/dev/a.md', 'wiki/dev/b.md'])
        self.assertEqual(advice(cap), 'wiki/*/*.md: shorten it')

    # ── what fails ──────────────────────────────────────────────────────

    def test_file_over_its_byte_cap(self) -> None:
        out = violations('word\n\n' * 400)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0], 'README.md: 2,400 bytes, cap 2,000')

    def test_bytes_are_bytes_not_characters(self) -> None:
        cap = DocCap('README.md', 10, None, 'FEATURES.md')
        self.assertEqual(violations('é' * 5, cap), [])
        self.assertEqual(len(violations('é' * 6, cap)), 1)

    def test_each_kind_of_block_over_the_word_cap(self) -> None:
        cases = {
            'bullet': f'intro\n\n- {WALL}\n- short\n',
            'paragraph': f'# Title\n\n{WALL}\n',
            'table cell': f'| Kind | Reads |\n|---|---|\n| **Email** | {WALL} |\n',
            'caption': f'<p align="center">\n<img src="a.png" alt="x">\n<br>\n<sub>{WALL}</sub>\n</p>\n',
        }
        for kind, text in cases.items():
            out = violations(text)
            self.assertEqual(len(out), 1, (kind, out))
            self.assertIn(f'{kind} of 13 words, cap 12: "', out[0])
        self.assertIn('README.md:3: bullet', violations(cases['bullet'])[0])

    def test_blocks_at_the_cap_pass(self) -> None:
        text = (
            f'# Title\n\n{FITS}\n\n- {FITS}\n- {FITS}\n\n'
            f'| a | b |\n|---|---|\n| {FITS} | {FITS} |\n\n'
            f'<table><tr><td>\n\n{FITS}\n\n</td><td>\n\n{FITS}\n\n</td></tr></table>\n'
        )
        self.assertEqual(violations(text), [])

    def test_a_bullet_runs_to_its_last_line(self) -> None:
        # A wrapped bullet is one block, however its lines are indented.
        text = '- one two three four five six\n  seven eight nine ten\neleven twelve thirteen\n'
        self.assertEqual(kinds(text), [(1, 'bullet', 13)])
        self.assertEqual(len(violations(text)), 1)

    def test_line_breaks_do_not_split_a_block(self) -> None:
        # <br> and other inline tags leave the text around them one block.
        text = '**Head**<br>\n' + '<br>'.join(['word word word'] * 5) + '\n'
        self.assertEqual(kinds(text), [(1, 'paragraph', 16)])
        self.assertEqual(len(violations(text)), 1)

    def test_html_cells_are_blocks_of_their_own(self) -> None:
        text = f'<table><tr><td>{FITS}</td><td>{FITS}</td></tr></table>\n'
        self.assertEqual([k[2] for k in kinds(text)], [12, 12])

    def test_numbered_and_nested_items(self) -> None:
        text = f'1. {FITS}\n2. {FITS}\n   - {FITS}\n   * {WALL}\n'
        self.assertEqual([k[2] for k in kinds(text)], [12, 12, 12, 13])

    def test_listed_doc_must_exist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = check_doc_size(tmp, (CAP,))
        self.assertEqual(out, ['README.md: listed in DOC_CAPS but not found'])

    def test_reads_the_doc_under_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'README.md')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(f'- {WALL}\n')
            self.assertEqual(len(check_doc_size(tmp, (CAP,))), 1)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(f'- {FITS}\n')
            self.assertEqual(check_doc_size(tmp, (CAP,)), [])

    def test_cli_says_what_to_do_once(self) -> None:
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check_doc_size.py')
        cap = next(c for c in DOC_CAPS if c.path == 'README.md')
        wall = ' '.join(['word'] * (cap.max_block_words + 1))
        with tempfile.TemporaryDirectory() as tmp:
            # The other capped docs are there and small: only the README is at fault.
            for other in DOC_CAPS:
                if '*' in other.path:
                    continue   # a pattern: it caps what is there
                os.makedirs(os.path.dirname(os.path.join(tmp, other.path)), exist_ok=True)
                with open(os.path.join(tmp, other.path), 'w', encoding='utf-8') as fh:
                    fh.write('# An index\n')
            path = os.path.join(tmp, 'README.md')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(f'# Loupe\n\n- {wall}\n- {wall}\n')
            bad = subprocess.run([sys.executable, script, '--root', tmp], capture_output=True, text=True)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('# Loupe\n\n- A short bullet.\n')
            good = subprocess.run([sys.executable, script, '--root', tmp], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn('FAIL  doc size violations: 2', bad.stderr)
        self.assertEqual(bad.stderr.count('What to do'), 1)
        self.assertIn(advice(cap), bad.stderr)
        self.assertIn('move the detail to', advice(cap))
        self.assertIn('link to it', advice(cap))
        self.assertEqual(good.returncode, 0)
        self.assertIn('OK    doc size: README.md', good.stdout)

    def test_cli_missing_doc_is_named_without_advice(self) -> None:
        # A capped doc that is not there is a violation; "move the detail" is no answer to it.
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check_doc_size.py')
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'README.md'), 'w', encoding='utf-8') as fh:
                fh.write('# Loupe\n\n- A short bullet.\n')
            out = subprocess.run([sys.executable, script, '--root', tmp], capture_output=True, text=True)
        missing = [cap.path for cap in DOC_CAPS if cap.path != 'README.md' and '*' not in cap.path]
        self.assertTrue(missing)
        self.assertEqual(out.returncode, 1)
        for path in missing:
            self.assertIn(f'{path}: listed in DOC_CAPS but not found', out.stderr)
        self.assertEqual(out.stderr.count('What to do'), 0)

    # ── what is not counted ─────────────────────────────────────────────

    def test_link_targets_tags_and_images_are_not_words(self) -> None:
        self.assertEqual(count_words('[Open Loupe](https://loupe.tools/)'), 2)
        self.assertEqual(count_words('[**Open Loupe**](https://loupe.tools/) &nbsp;·&nbsp; [Features](FEATURES.md)'), 3)
        self.assertEqual(count_words('see [the list](FEATURES.md#-supported-formats "every format we read").'), 3)
        self.assertEqual(count_words('[a](https://en.wikipedia.org/wiki/X_(y)) b'), 2)
        self.assertEqual(count_words('[text][ref] and more'), 3)
        self.assertEqual(count_words('[![License: MPL-2.0](https://img.shields.io/x.svg)](LICENSE)'), 0)
        self.assertEqual(count_words('<img src="a.png" alt="ten words of alt text nobody reads on the page" width="900">'), 0)
        self.assertEqual(count_words('paste with <kbd>Ctrl</kbd>+<kbd>V</kbd>'), 4)
        self.assertEqual(count_words('SPF / DKIM / DMARC — `loupe.html` · 97–2003'), 5)

    def test_fenced_code_is_not_counted(self) -> None:
        code = '\n'.join([WALL] * 3)
        for fence in ('```', '~~~', '````'):
            text = f'Before.\n\n{fence}bash\n{code}\n{fence}\n\nAfter.\n'
            self.assertEqual(kinds(text), [(1, 'paragraph', 1), (9, 'paragraph', 1)], fence)
            self.assertEqual(violations(text), [])
        # Indented inside a bullet, as in a list item with a command.
        text = f'- **Signed.** Verify it:\n\n  ```bash\n  {WALL}\n  ```\n\n- next\n'
        self.assertEqual(violations(text), [])

    def test_comments_and_link_definitions_are_not_counted(self) -> None:
        text = f'Para.\n\n<!-- {WALL}\n\n{WALL} -->\n\n[ref]: https://example.invalid/{"x" * 80} "{WALL}"\n\nEnd.\n'
        self.assertEqual(kinds(text), [(1, 'paragraph', 1), (9, 'paragraph', 1)])
        # In a line, across lines, and several in a row.
        self.assertEqual(kinds(f'one <!-- {WALL} --> two <!-- {WALL} --> three\n'), [(1, 'paragraph', 3)])
        self.assertEqual(kinds(f'one <!-- {WALL}\n{WALL}\n--> two <!--\n{WALL} --> three\n\nfour\n'),
                         [(1, 'paragraph', 3), (6, 'paragraph', 1)])
        self.assertEqual(kinds(f'<!--\n{WALL}\n-->\n- item\n'), [(4, 'bullet', 1)])

    # ── ways to hide a wall of text, and inputs built to be slow ────────

    def test_an_open_fence_cannot_swallow_the_rest(self) -> None:
        out = violations(f'Intro.\n\n```\n{WALL}\n\n{WALL}\n')
        self.assertEqual(out, ['README.md:3: code fence is never closed; close it'])

    def test_a_fence_is_closed_only_by_its_own_kind(self) -> None:
        # ~~~ does not close ```, a shorter run does not close a longer one,
        # and a fence with text after it does not close.
        for inner in ('~~~', '```', '```` not a close'):
            text = f'````\n{inner}\n````\n\n{WALL}\n'
            self.assertEqual(len(violations(text)), 1, inner)
            self.assertIn('paragraph of 13 words', violations(text)[0])

    def test_a_fence_mid_line_is_text(self) -> None:
        text = f'Use ``` to fence. {WALL}\n'
        self.assertEqual(len(violations(text)), 1)

    def test_inline_code_at_a_line_start_opens_no_fence(self) -> None:
        # ```x``` is inline code: read as a fence, it would hide the prose
        # up to the next fence and count that fence's code instead.
        text = f'```not a fence``` {WALL}\n\n{WALL}\n\n```\ncode\n```\n'
        out = violations(text)
        self.assertEqual(len(out), 2, out)
        self.assertIn('README.md:1: paragraph of 16 words', out[0])
        self.assertIn('README.md:3: paragraph of 13 words', out[1])

    def test_an_indented_fence_outside_a_list_is_code_text(self) -> None:
        # Four spaces in, ``` is a line of an indented code block: the
        # prose after it is on the page, and counted.
        text = f'Intro.\n\n    ```\n\n{WALL}\n\n    ```\n'
        self.assertEqual([k[2] for k in kinds(text)], [1, 13])
        # Inside a list item the same fence is a fence.
        text = f'- item\n\n    ```\n    {WALL}\n    ```\n\nAfter.\n\n    ```\n\n{WALL}\n'
        self.assertEqual([k[2] for k in kinds(text)], [1, 1, 13])

    def test_a_number_mid_paragraph_starts_no_list(self) -> None:
        text = 'one two three four five six\n2019. seven eight nine ten eleven\n3) twelve thirteen\n'
        self.assertEqual(kinds(text), [(1, 'paragraph', 15)])
        # "1." does, and so does any number after a list item.
        self.assertEqual([k[1:] for k in kinds('intro\n1. one\n2. two\n')],
                         [('paragraph', 1), ('bullet', 1), ('bullet', 1)])

    def test_a_link_definition_with_prose_is_prose(self) -> None:
        self.assertEqual(kinds(f'[note]: {WALL}\n'), [(1, 'paragraph', 14)])
        self.assertEqual(kinds("[a]: https://example.invalid/x 'title words here'\n[b]: <x> (more title)\n"), [])

    def test_a_comment_in_code_hides_nothing_after_it(self) -> None:
        # The "<!--" is code; the "-->" further down closes no comment.
        text = f'```html\n<!-- a comment\n```\n\n{WALL}\n\nSee the arrow -->\n'
        self.assertEqual(kinds(text), [(5, 'paragraph', 13), (7, 'paragraph', 3)])

    def test_a_fence_in_a_comment_opens_nothing(self) -> None:
        text = f'<!--\n```\n-->\n\n{WALL}\n'
        self.assertEqual(kinds(text), [(5, 'paragraph', 13)])
        self.assertEqual(len(violations(text)), 1)

    def test_a_comment_opener_in_a_code_span_is_text(self) -> None:
        # As in a sentence about HTML: the prose up to a later "-->" counts.
        text = f'Write `<!--` with care. {WALL}\n\n{WALL}\n\nThen close it with `-->`.\n'
        self.assertEqual([k[2] for k in kinds(text)], [16, 13, 4])
        self.assertEqual(kinds(f'`a` <!-- {WALL} --> b `<!--` c\n'), [(1, 'paragraph', 3)])

    def test_a_comment_that_never_closes_is_text(self) -> None:
        text = f'Intro.\n\n<!-- {WALL}\n\n{WALL}\n'
        self.assertEqual([k[2] for k in kinds(text)], [1, 13, 13])

    def test_link_text_and_bare_text_still_count(self) -> None:
        self.assertEqual(count_words(f'[{WALL}](x.md)'), 13)
        self.assertEqual(count_words(f'[a]({WALL})'), 13)           # no link target has spaces: it is read
        self.assertEqual(count_words(f'<sub>{WALL}</sub>'), 13)
        self.assertEqual(count_words(f'`{WALL}`'), 13)                # inline code is read
        self.assertEqual(count_words('a <b c'), 3)                    # an unclosed "<" hides nothing
        self.assertEqual(count_words(f'if x < 5 {WALL} and y > 3'), 19)   # "<" and ">" in prose are no tag
        self.assertEqual(count_words(f'< {WALL} >'), 13)
        self.assertEqual(count_words('see <https://example.invalid/a> now'), 3)

    def test_markup_in_a_code_span_is_text(self) -> None:
        # The page shows `<script>` and `[a](b)` as they are written.
        self.assertEqual(count_words('the `<script>` element and `[a](b c)`'), 6)
        self.assertEqual(count_words('[see `a[0]` here](x.md) now'), 4)
        self.assertEqual(count_words('``a ` <b>`` and <b>c</b>'), 4)
        self.assertEqual(count_words('a ` b <kbd>c</kbd>'), 3)           # one backtick alone opens no span
        # A block tag in a code span does not cut the block in two.
        text = 'one two three four five six `<td>` seven eight nine ten eleven twelve thirteen\n'
        self.assertEqual(kinds(text), [(1, 'paragraph', 14)])
        self.assertEqual(len(violations(text)), 1)

    def test_only_markdown_line_ends_split_lines(self) -> None:
        # A form feed or U+2028 is no line end on the page: no bullet starts after it.
        for sep in ('\x0c', '\x0b', '\u2028', '\u2029', '\x85', '\x1c'):
            text = 'one two three four five six seven' + sep + '- eight nine ten eleven twelve thirteen\n'
            self.assertEqual(len(kinds(text)), 1, repr(sep))
            self.assertEqual(len(violations(text)), 1, repr(sep))

    def test_the_excerpt_prints_no_control_characters(self) -> None:
        out = violations(f'- \x1b[31m{WALL}\x07\n')
        self.assertEqual(len(out), 1)
        self.assertNotIn('\x1b', out[0])
        self.assertNotIn('\x07', out[0])

    def test_a_table_without_edge_pipes_is_read_whole(self) -> None:
        # Not split into cells, so it can only count more, never less.
        text = f'a | b\n--- | ---\n{FITS} | word\n'
        self.assertEqual(len(violations(text)), 1)

    def test_rows_without_a_rule_are_a_paragraph(self) -> None:
        # No |---| under the first row, or one cut off by a blank line: the
        # page shows the rows as text with pipes, one block.
        self.assertEqual(kinds(f'| {FITS} | one |\n| {FITS} | two |\n'), [(1, 'paragraph', 26)])
        text = f'| a | b |\n|---|---|\n| c | d |\n\n| {FITS} | one |\n| two | three |\n'
        self.assertEqual([k[1:] for k in kinds(text)], [('table cell', 1)] * 4 + [('paragraph', 15)])
        # A rule of another width starts no table either.
        self.assertEqual(kinds(f'| {FITS} | one |\n|---|\n| two | three |\n'), [(1, 'paragraph', 15)])
        self.assertEqual([k[2] for k in kinds('| a | b |\n| :-- | --: |\n| | d |\n')], [1, 1, 1])

    def test_escaped_pipes_stay_in_their_cell(self) -> None:
        text = '| a | b |\n|---|---|\n| one \\| two three | four |\n'
        self.assertEqual([k[2] for k in kinds(text)], [1, 1, 3, 1])

    def test_quoted_and_crlf_text(self) -> None:
        text = f'> {WALL}\r\n\r\n> - {WALL}\r\n'
        self.assertEqual([k[1:] for k in kinds(text)], [('paragraph', 13), ('bullet', 13)])

    def test_undecodable_bytes_are_counted_not_fatal(self) -> None:
        data = b'- ' + b'\xff\xfe word' * 13 + b'\n'
        self.assertEqual(len(check_doc(CAP, data)), 1)

    def test_hostile_runs_finish_fast(self) -> None:
        n = 50_000   # one long line each: what a pattern that retries would choke on
        m = 10_000   # many lines each: what a search restarted per line would choke on
        runs = [
            '<' * n, '[' * n, '![' * n, '](' * n, '(' * n, '`' * n, '|' * n, '> ' * n,
            '<!--' * n, '<td' * n, '&' * n, '&#' * n, ' ' * n + 'x', '<!---->' * n,
            '[a](' + 'a(' * n, '[a](' + '(' * n + ')' * n, '<a ' + 'b ' * n, '<a:' * n,
            '- ' * n, '#' * n, '[x]: ' * n, '|\\' * n, '`<!--' * n + '-->', '\x0c- ' * n,
            '` `` ' * n, '`' * n + ' ' + '`' * (n - 1), ''.join('`' * k + ' ' for k in range(1, 300)) * 2,
            '\n' * m, '```\n' * m, '<!--\n' * m, 'a <!--\n--> ' * m, '<!--\n-->\n' * m,
            '<!-- ' * m + '\n-->', '|\n' * m, '|a|\n|-|\n' * m, '- a\n' * m, '<td>a\n' * m,
        ]
        t0 = time.perf_counter()
        for run in runs:
            check_doc(CAP, run.encode('utf-8'))
            check_doc(CAP, ('word ' + run + '\n').encode('utf-8'))
            measure((run + '\n\n' + run).encode('utf-8'))
        # About a second in all, in proportion to the length; a pattern that
        # retries a run would take minutes. The bound is for a loaded runner.
        self.assertLess(time.perf_counter() - t0, 20.0)


if __name__ == '__main__':
    unittest.main()
