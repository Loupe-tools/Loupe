"""Doc size gate: a front page stays a front page, an index an index, and
a page of the wiki stays readable.

``DOC_CAPS`` lists the docs that are capped and their two numbers: the
size of the file in bytes, and the words in any one block (a bullet, a
paragraph, a caption, a table cell or a heading). A row whose path holds
a ``*`` caps every file it matches. Words are counted as a
reader of the rendered page meets them: link targets, images, HTML tags,
HTML comments and fenced code do not count. A word is a run between
spaces that holds a letter or a digit.

It is not a Markdown parser: it knows the constructs these docs use, and
where it has to guess it counts more, not less (an indented code block
and a table row with no pipe in front are read as prose).

To cap another doc, add a row. Standard library only, one pass per file.
"""
from __future__ import annotations

import glob
import html
import os
import re
from typing import NamedTuple, Optional

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


class DocCap(NamedTuple):
    path: str                    # relative to the repository root; with a "*", every file it matches
    max_bytes: Optional[int]     # size of the file; None = not capped
    max_block_words: Optional[int]  # words in one block; None = not capped
    detail_in: str               # where the detail goes instead
    how: Optional[str] = None    # what to do, when moving the detail elsewhere is not the answer


DOC_CAPS: tuple[DocCap, ...] = (
    # AGENTS.md § Commits and docs states the same numbers for README.md.
    DocCap('README.md', 13500, 45, 'a page under wiki/ (wiki/README.md lists them)'),
    # The three root docs are indexes of the pages under wiki/: a line or two
    # and a link for each area (SECURITY.md also holds the security policy in
    # full). Only their size is capped, a little above what the index needs:
    # raise a cap for new index entries, never to fit text that is a page's.
    DocCap('FEATURES.md', 4500, None, 'its page under wiki/features/'),
    DocCap('SECURITY.md', 10500, None, 'its page under wiki/security/'),
    DocCap('CONTRIBUTING.md', 7500, None, 'its page under wiki/dev/'),
    # The pages are written for a person to read; wiki/dev/writing-docs.md
    # has the rules and states the same two numbers.
    DocCap('wiki/*/*.md', 12000, 50, '',
           'write one idea per cell, bullet or paragraph; what needs more is a section with '
           'a heading, what a reader does not need goes, and a page that is too long is split '
           'by topic (wiki/dev/writing-docs.md)'),
)

# Pages that have not been rewritten for a reader yet: the caps do not
# apply to them. A page leaves this list in the change that rewrites it,
# and none is added.
WIKI_PENDING: frozenset = frozenset({
    'wiki/dev/adding-things.md',
    'wiki/dev/building-from-source.md',
    'wiki/dev/contents-scan.md',
    'wiki/dev/encoded-content-pipeline.md',
    'wiki/dev/footguns-and-tripwires.md',
    'wiki/dev/footguns-cheat-sheet.md',
    'wiki/dev/ioc-conventions.md',
    'wiki/dev/node-build.md',
    'wiki/dev/persistence-keys.md',
    'wiki/dev/renderer-contract.md',
    'wiki/dev/report-and-summary.md',
    'wiki/dev/risk-tier-calibration.md',
    'wiki/dev/risk-tiers-by-format.md',
    'wiki/dev/script-evaluators.md',
    'wiki/dev/testing.md',
    'wiki/dev/workers-and-yara.md',
    'wiki/dev/workspace-and-scratchpad.md',
    'wiki/features/archives.md',
    'wiki/features/browser-extensions-and-npm.md',
    'wiki/features/certificates-and-openpgp.md',
    'wiki/features/cross-cutting-analysis.md',
    'wiki/features/documents-and-office.md',
    'wiki/features/dotnet-python-autoit-go.md',
    'wiki/features/exports.md',
    'wiki/features/ioc-extraction.md',
    'wiki/features/mcp-server.md',
    'wiki/features/native-binaries.md',
    'wiki/features/scratchpad.md',
    'wiki/features/scripts-java-web-images.md',
    'wiki/features/supported-formats.md',
    'wiki/features/timeline.md',
    'wiki/features/user-interface.md',
    'wiki/features/windows-and-macos.md',
    'wiki/security/content-security-policy.md',
    'wiki/security/mcp-server-security.md',
    'wiki/security/parser-limits.md',
    'wiki/security/program-reader-limits.md',
    'wiki/security/script-evaluator-limits.md',
    'wiki/security/security-design-decisions.md',
    'wiki/security/threat-model.md',
})


class Block(NamedTuple):
    line: int   # 1-based line the block starts on
    kind: str   # 'bullet', 'paragraph', 'caption', 'table cell', 'heading'
    text: str   # as written, lines joined by a space


_FENCE_RE = re.compile(r'^(\s*)(`{3,}|~{3,})')
_HEADING_RE = re.compile(r'^\s{0,3}#{1,6}(?:\s|$)')
_BULLET_RE = re.compile(r'^\s*(?:[-*+]|(\d{1,9})[.)])\s+')
_QUOTE_RE = re.compile(r'^\s*(?:>\s?)+')
# [label]: target "title" and nothing else: with more words it is prose.
_REF_DEF_RE = re.compile(
    r'''^\s{0,3}\[[^\[\]]+\]:\s*\S+(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*$'''
)
_TABLE_RULE_CELL_RE = re.compile(r'^\s*:?-+:?\s*$')
# Tags that end the block they stand in. <br>, <sub>, <b>, <kbd>, <img>
# and the like are inline: the text around them is one block.
_BLOCK_TAG_RE = re.compile(
    r'</?(?:p|div|table|thead|tbody|tfoot|tr|td|th|ul|ol|li|dl|dt|dd|h[1-6]|'
    r'blockquote|details|summary|section|center|hr)\b[^<>]*>',
    re.IGNORECASE,
)
# A tag starts with a name, "/", "!" or "?": "a < b and c > d" is text.
_TAG_RE = re.compile(r'<[A-Za-z/!?][^<>]*>')
# <https://…> is shown as its address: one word.
_AUTOLINK_RE = re.compile(r'<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^<>\s]*>')
_IMAGE_RE = re.compile(r'!\[[^\[\]]*\]\((?:[^()\s]|\([^()\s]*\))*(?:\s+"[^"]*")?\)')
_LINK_RE = re.compile(r'\[([^\[\]]*)\]\((?:[^()\s]|\([^()\s]*\))*(?:\s+"[^"]*")?\)')
_REF_LINK_RE = re.compile(r'\[([^\[\]]*)\]\[[^\[\]]*\]')


_TICKS_RE = re.compile(r'`+')
# Inside a code span these are shown as they are: no tag, link or entity.
_CODE_SHIELD = {ord(c): '·' for c in '<>[]()&'}


def _shield_code(text: str) -> str:
    """Take the markup characters out of code spans (`<td>`, `[a](b)`):
    the page shows them as text, so they open no tag and no link."""
    runs = [(m.start(), m.end()) for m in _TICKS_RE.finditer(text)]
    if len(runs) < 2:
        return text
    later: dict[int, list[int]] = {}   # run length -> indices of its runs, last first
    for idx in range(len(runs) - 1, -1, -1):
        later.setdefault(runs[idx][1] - runs[idx][0], []).append(idx)
    out: list[str] = []
    pos = 0
    idx = 0
    while idx < len(runs):
        start, end = runs[idx]
        same = later[end - start]
        while same and same[-1] <= idx:
            same.pop()
        if not same:
            idx += 1          # no closing run of this length: literal backticks
            continue
        close = same[-1]
        out.append(text[pos:end])
        out.append(text[end:runs[close][0]].translate(_CODE_SHIELD))
        pos = runs[close][0]
        idx = close + 1
    out.append(text[pos:])
    return ''.join(out)


def _table_cells(row: str) -> list[str]:
    """Cells of a pipe-table row, empty ones too; ``\\|`` is a pipe inside a cell."""
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(row):
        ch = row[i]
        if ch == '\\' and i + 1 < len(row) and row[i + 1] == '|':
            cur.append('|')
            i += 2
            continue
        if ch == '|':
            cells.append(''.join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append(''.join(cur))
    # The pipes at the two ends of the row bound no cell.
    if cells and not cells[0].strip():
        cells = cells[1:]
    if cells and not cells[-1].strip():
        cells = cells[:-1]
    return [c.strip() for c in cells]


def _table_starts(header: str, rule: str) -> bool:
    """A table is a row and, right under it, a rule (|---|:-:|) of as many
    cells. Rows with no rule under the first are a paragraph with pipes."""
    if '|' not in rule or '-' not in rule:
        return False
    cells = _table_cells(rule)
    return (
        all(_TABLE_RULE_CELL_RE.match(c) for c in cells)
        and len(cells) == len(_table_cells(header))
    )


def _drop_comments(line: str) -> tuple[str, str]:
    """A line without its closed <!-- … --> spans, and the comment it
    leaves open ('' if none), from its "<!--" to the end of the line.
    A "<!--" inside a code span (`<!--`) is text."""
    out: list[str] = []
    pos = 0
    ticks = 0   # backticks before pos: odd = inside a code span
    while True:
        start = line.find('<!--', pos)
        if start < 0:
            out.append(line[pos:])
            return ''.join(out), ''
        ticks += line.count('`', pos, start)
        if ticks % 2:
            out.append(line[pos:start + 4])
            pos = start + 4
            continue
        out.append(line[pos:start])
        end = line.find('-->', start + 4)
        if end < 0:
            return ''.join(out), line[start:]
        out.append(' ')
        pos = end + 3


def _fence_opens(line: str, in_list: bool) -> str:
    """The fence a line opens ('```', '~~~~', …), or ''."""
    m = _FENCE_RE.match(line)
    if not m:
        return ''
    # Four spaces in make it indented code, except inside a list item.
    if len(m.group(1).expandtabs(4)) > 3 and not in_list:
        return ''
    # After a backtick fence, a backtick makes the line inline code.
    if m.group(2)[0] == '`' and '`' in line[m.end():]:
        return ''
    return m.group(2)


def _fence_closes(line: str, fence: str) -> bool:
    m = _FENCE_RE.match(line)
    return bool(
        m and m.group(2)[0] == fence[0] and len(m.group(2)) >= len(fence)
        and not line[m.end():].strip()
    )


def split_blocks(text: str) -> tuple[list[Block], Optional[int]]:
    """Cut Markdown into blocks, fenced code and HTML comments left out.

    Returns the blocks and the line of a fence that is never closed (the
    rest of the file would hide in it), or None.
    """
    blocks: list[Block] = []
    cur: list[str] = []
    cur_line = 0
    cur_kind = 'paragraph'

    def flush() -> None:
        nonlocal cur
        if cur:
            joined = ' '.join(cur)
            kind = cur_kind
            if kind == 'paragraph' and '<sub' in joined.lower():
                kind = 'caption'
            blocks.append(Block(cur_line, kind, joined))
            cur = []

    def add(piece: str, lineno: int, kind: str) -> None:
        nonlocal cur_line, cur_kind
        if not piece.strip():
            return
        if not cur:
            cur_line = lineno
            cur_kind = kind
        cur.append(piece.strip())

    # Markdown's line ends only: a form feed or U+2028 starts no bullet.
    lines = text.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    fence = ''
    fence_line = 0
    comments_end = False   # no "-->" from here on: a "<!--" is text
    table = 0              # rows of the table the line is in, 0 outside one
    in_list = False        # a list item is open: its lines may be indented
    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        if fence:
            if _fence_closes(raw, fence):
                fence = ''
            continue
        fence = _fence_opens(raw, in_list)
        if fence:
            flush()
            table = 0
            fence_line = lineno
            continue
        # <!-- … --> is not rendered, and nothing inside it is Markdown (a
        # fence there opens nothing). One that never closes is text.
        if not comments_end and '<!--' in raw:
            kept, opened = _drop_comments(raw)
            parts = [kept]
            has_text = bool(kept.strip())
            while opened:
                j = i
                while j < len(lines) and '-->' not in lines[j]:
                    j += 1
                if j == len(lines):
                    comments_end = True
                    parts.append(opened)
                    break
                if not has_text:
                    flush()
                    lineno = j + 1
                kept, opened = _drop_comments(lines[j][lines[j].index('-->') + 3:])
                parts.append(kept)
                has_text = has_text or bool(kept.strip())
                i = j + 1
            raw = ' '.join(parts)
        line = _QUOTE_RE.sub('', raw, count=1)
        if line.lstrip().startswith('|') and (
            table or (i < len(lines) and _table_starts(line, _QUOTE_RE.sub('', lines[i], count=1)))
        ):
            flush()
            table += 1
            if table != 2:   # the second row is the rule
                for cell in _table_cells(line):
                    if cell:
                        blocks.append(Block(lineno, 'table cell', cell))
            continue
        table = 0
        if not line.strip() or _REF_DEF_RE.match(line):
            flush()
            continue
        if _HEADING_RE.match(line):
            flush()
            blocks.append(Block(lineno, 'heading', line.strip().lstrip('#').strip()))
            continue
        kind = 'paragraph'
        m = _BULLET_RE.match(line)
        # In the middle of a paragraph only "1." starts a numbered list:
        # "2019. was the year" there is the paragraph's next line.
        if m and m.group(1) and int(m.group(1)) != 1 and cur and cur_kind == 'paragraph' and not in_list:
            m = None
        if m:
            flush()
            kind = 'bullet'
            in_list = True
            line = line[m.end():]
        elif not line[:1].isspace() and not cur:
            in_list = False   # an unindented line that starts a block ends the list
        for n, piece in enumerate(_BLOCK_TAG_RE.split(_shield_code(line))):
            if n:
                flush()
                kind = 'paragraph'
            add(piece, lineno, kind)
    flush()
    return blocks, (fence_line if fence else None)


def count_words(text: str) -> int:
    """Words a reader meets: no link targets, images or HTML tags."""
    text = _shield_code(text)
    text = _IMAGE_RE.sub(' ', text)
    text = _LINK_RE.sub(r'\1', text)
    text = _REF_LINK_RE.sub(r'\1', text)
    text = _AUTOLINK_RE.sub(' link ', text)
    text = _TAG_RE.sub(' ', text)
    text = html.unescape(text)
    return sum(1 for tok in text.split() if any(c.isalnum() for c in tok))


def _excerpt(text: str, width: int = 60) -> str:
    text = ''.join(c if c.isprintable() else '?' for c in ' '.join(text.split()))
    return text if len(text) <= width else text[:width - 1].rstrip() + '…'


def advice(cap: DocCap) -> str:
    """What to do about a violation, said once per row by the CLI."""
    if cap.how:
        return f'{cap.path}: {cap.how}'
    return (
        f'{cap.path}: say what the reader gets in a sentence or two, move the '
        f'detail to {cap.detail_in}, and link to it (AGENTS.md § Commits and docs)'
    )


def capped_files(cap: DocCap, root: Optional[str] = None,
                 pending: Optional[frozenset] = None) -> list[str]:
    """The files a row caps, relative to `root`: its path, or what its
    pattern matches there but for the pages still pending."""
    if '*' not in cap.path:
        return [cap.path]
    base = root or _REPO
    skip = WIKI_PENDING if pending is None else pending
    found = [
        os.path.relpath(p, base).replace(os.sep, '/')
        for p in glob.glob(os.path.join(base, *cap.path.split('/')))
        if os.path.isfile(p)
    ]
    return sorted(rel for rel in found if rel not in skip)


def check_doc(cap: DocCap, data: bytes, path: Optional[str] = None) -> list[str]:
    """Violations of one doc's caps, given its bytes (`path`: the file, when
    the row is a pattern)."""
    name = path or cap.path
    violations: list[str] = []
    if cap.max_bytes is not None and len(data) > cap.max_bytes:
        violations.append(f'{name}: {len(data):,} bytes, cap {cap.max_bytes:,}')
    blocks, open_fence = split_blocks(data.decode('utf-8', errors='replace'))
    if open_fence is not None:
        violations.append(
            f'{name}:{open_fence}: code fence is never closed; close it'
        )
    if cap.max_block_words is not None:
        for block in blocks:
            words = count_words(block.text)
            if words > cap.max_block_words:
                violations.append(
                    f'{name}:{block.line}: {block.kind} of {words} words, '
                    f'cap {cap.max_block_words}: "{_excerpt(block.text)}"'
                )
    return violations


def measure(data: bytes) -> tuple[int, int]:
    """(bytes, words of the largest block) of one doc."""
    blocks, _open = split_blocks(data.decode('utf-8', errors='replace'))
    return len(data), max((count_words(b.text) for b in blocks), default=0)


def violations_by_cap(root: Optional[str] = None,
                      caps: Optional[tuple[DocCap, ...]] = None,
                      pending: Optional[frozenset] = None) -> list[tuple[DocCap, list[str]]]:
    """Each row with the violations of the files it caps."""
    base = root or _REPO
    out: list[tuple[DocCap, list[str]]] = []
    for cap in (DOC_CAPS if caps is None else caps):
        violations: list[str] = []
        for rel in capped_files(cap, base, pending):
            path = os.path.join(base, rel)
            if not os.path.isfile(path):
                violations.append(f'{rel}: listed in DOC_CAPS but not found')
                continue
            with open(path, 'rb') as fh:
                violations.extend(check_doc(cap, fh.read(), rel))
        out.append((cap, violations))
    return out


def check_doc_size(root: Optional[str] = None,
                   caps: Optional[tuple[DocCap, ...]] = None,
                   pending: Optional[frozenset] = None) -> list[str]:
    return [v for _cap, found in violations_by_cap(root, caps, pending) for v in found]
