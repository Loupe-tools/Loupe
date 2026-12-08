"""Doc links gate — relative links and anchors in the repository's Markdown.

For every Markdown doc of the checkout, each relative link must point at a
file of the checkout and each ``#anchor`` at a heading of the file it names,
by GitHub's slug rules. A Markdown file under ``docs/`` fails as well: that
folder is the GitHub Pages root, so a page there is published with the app.

The files of the checkout are the ones ``git add -A`` would hold (tracked,
plus new files that are not ignored), so a build output or a file that exists
only on one machine is not a valid target. Without git (a source tarball) the
tree is walked instead. External links are not fetched.

The scanner reads each paragraph once: code spans, fenced blocks and HTML
comments hold no links. Where it has to look ahead (for the end of a code
span, a tag, a title) it asks an index built once per paragraph, or stops
after a fixed distance, so a file of brackets or backticks cannot make it
slow.
"""
from __future__ import annotations

import html
import os
import re
import subprocess
import unicodedata
from array import array
from bisect import bisect_left
from typing import NamedTuple
from urllib.parse import unquote

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Folders whose Markdown is not the repository's own documentation.
_SKIP_DIRS = frozenset({'vendor', 'node_modules', 'dist', '.pi', '.git'})
# Folders of samples and test data: only a README.md there is a doc.
_FIXTURE_ROOTS = frozenset({'examples', 'tests'})
# The GitHub Pages root: what is tracked there is published with the app.
_PAGES_ROOT = 'docs'
# Folders the walk (no git) does not enter, on top of _SKIP_DIRS.
_WALK_SKIP = frozenset({'playwright-report', 'test-results', '__pycache__'})

_MAX_DOC_BYTES = 1024 * 1024
_MAX_TAG = 4096          # an HTML tag longer than this is read as text
_MAX_LABEL = 1000        # CommonMark's limit on a link label
_MAX_PAREN_DEPTH = 32    # cmark's limit on parentheses in a destination

_FENCE_RE = re.compile(r'^[ \t]*(`{3,}|~{3,})(.*)$')
_ATX_RE = re.compile(r'^ {0,3}(#{1,6})(?:[ \t]+(.*))?$')
_SETEXT_RE = re.compile(r'^ {0,3}(=+|-+)[ \t]*$')
# Matched at a position, so neither is anchored.
_LIST_RE = re.compile(r' {0,3}(?:[-*+]|\d{1,9}[.)])(?:[ \t]+|$)')
_QUOTE_RE = re.compile(r' {0,3}>[ \t]?')
_MAX_NESTING = 64         # block quotes and list items around one line
_REF_DEF_RE = re.compile(r'^ {0,3}\[([^\]\[]{1,1000})\]:[ \t]*(\S+)')
_SCHEME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.\-]*:')
_ATTR_RE = re.compile(
    r'''(?<![\w-])(href|src|id|name)[ \t\n]*=[ \t\n]*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))''', re.I)
_MD_EXT = ('.md', '.markdown')
_TAG_NAME_RE = re.compile(r'/?[A-Za-z][A-Za-z0-9-]*')
_ENTITY_RE = re.compile(r'&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});')
_ASCII_PUNCT = frozenset('!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~')
_UNESCAPE_RE = re.compile(r'\\([!-/:-@\[-`{-~])')
_INF = float('inf')


# ── Which files ──────────────────────────────────────────────────────────────

def _git_files(root: str) -> list[str] | None:
    """The files `git add -A` would hold, or None when `root` is not a checkout."""
    if not os.path.exists(os.path.join(root, '.git')):
        return None
    try:
        proc = subprocess.run(
            ['git', '-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
            capture_output=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    names = proc.stdout.decode('utf-8', errors='surrogateescape').split('\0')
    return [n for n in names if n and os.path.lexists(os.path.join(root, n))]


def _walk_files(root: str) -> list[str]:
    out: list[str] = []
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d not in _WALK_SKIP
                         and (not d.startswith('.') or d == '.github'))
        for fn in sorted(files):
            out.append(os.path.relpath(os.path.join(cur, fn), root).replace(os.sep, '/'))
    return out


def checkout_files(root: str) -> list[str]:
    files = _git_files(root)
    if files is None:
        files = _walk_files(root)
    return sorted(set(files))


def is_doc(rel: str) -> bool:
    """Is this path one of the repository's own Markdown docs?"""
    if not rel.lower().endswith(_MD_EXT):
        return False
    parts = rel.split('/')
    if any(p in _SKIP_DIRS for p in parts[:-1]):
        return False
    if parts[0] in _FIXTURE_ROOTS and parts[-1] != 'README.md':
        return False
    return True


# ── GitHub's heading anchors ─────────────────────────────────────────────────

def slug(text: str) -> str:
    """GitHub's anchor for a heading's text (before the -1, -2 of a repeat).

    Lower-cased; letters, marks, digits, letter numbers, connector punctuation
    and `-` kept; spaces become `-`; everything else (punctuation, symbols,
    emoji, format characters) dropped. A variation selector is a mark, so the
    one after an emoji stays.
    """
    out: list[str] = []
    for ch in text.lower():
        if ch == ' ':
            out.append('-')
        elif ch == '-':
            out.append(ch)
        else:
            cat = unicodedata.category(ch)
            if cat[0] in 'LM' or cat in ('Nd', 'Nl', 'Pc'):
                out.append(ch)
    return ''.join(out)


class Slugger:
    """Anchors of one file, in heading order: a repeat gets -1, -2, …"""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def add(self, text: str) -> str:
        base = slug(text)
        result = base
        while result in self._seen:
            self._seen[base] += 1
            result = f'{base}-{self._seen[base]}'
        self._seen[result] = 0
        return result


class _Finder:
    """Next position of a character at or after `i`, whatever order it is asked in."""

    def __init__(self, s: str, ch: str) -> None:
        self._s, self._ch = s, ch
        self._at: array | None = None

    def next(self, i: int) -> float:
        if self._at is None:
            at, s, ch = array('L'), self._s, self._ch
            j = s.find(ch)
            while j >= 0:
                at.append(j)
                j = s.find(ch, j + 1)
            self._at = at
        k = bisect_left(self._at, i)
        return self._at[k] if k < len(self._at) else _INF


def _decode_entities(s: str) -> str:
    return _ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), s)


def _is_word(ch: str) -> bool:
    return ch.isalnum()


def heading_text(src: str) -> str:
    """The text GitHub slugs for a heading: its source without the markup."""
    events: list = []
    _scan_inline(src, events, want_text=True)
    return _decode_entities(''.join(events)).strip()


# ── Inline scanner ───────────────────────────────────────────────────────────

def _parse_destination(s: str, j: int, n: int, gt: _Finder, quote: dict) -> tuple[str, int, int, int] | None:
    """Read `dest "title")` from j (just after `](`).

    Returns (dest, index after `)`, start of dest, end of dest): the last two
    bound the destination as written, without the `<` `>` around it.
    """
    while j < n and s[j] in ' \t\n':
        j += 1
    if j >= n:
        return None
    if s[j] == '<':
        k = gt.next(j + 1)
        if k == _INF or k - j > _MAX_TAG:
            return None
        k = int(k)
        dest = s[j + 1:k]
        if '\n' in dest or '<' in dest:
            return None
        d0, d1 = j + 1, k
        j = k + 1
    else:
        start, depth = j, 0
        while j < n:
            ch = s[j]
            if ch == '\\' and j + 1 < n and s[j + 1] in _ASCII_PUNCT:
                j += 2
                continue
            if ch == '(':
                depth += 1
                if depth > _MAX_PAREN_DEPTH:
                    return None
            elif ch == ')':
                if depth == 0:
                    break
                depth -= 1
            elif ch <= ' ':
                break
            j += 1
        if depth != 0:
            return None
        dest = s[start:j]
        d0, d1 = start, j
    while j < n and s[j] in ' \t\n':
        j += 1
    if j < n and s[j] in '"\'(':
        close = ')' if s[j] == '(' else s[j]
        k = quote[close].next(j + 1)
        if k == _INF:
            return None
        j = int(k) + 1
        while j < n and s[j] in ' \t\n':
            j += 1
    if j < n and s[j] == ')':
        return dest, j + 1, d0, d1
    return None


def _scan_inline(s: str, events: list, want_text: bool = False) -> None:
    """One pass over a paragraph.

    With `want_text`, `events` receives the pieces of its plain text (what a
    heading's anchor is made of). Otherwise it receives `('link', offset,
    dest, start, end, embedded, html)` for each link, image or HTML `href` /
    `src` (`s[start:end]` is the destination as written; `embedded` is true
    for an image and for `src`, `html` for an attribute value), and
    `('anchor', offset, name)` for each HTML `id` / `name`.
    """
    n = len(s)
    # Backtick runs by length, in order: a code span closes at the next run
    # of the same length.
    runs: dict[int, list[int]] = {}
    i = 0
    while True:
        i = s.find('`', i)
        if i < 0:
            break
        j = i
        while j < n and s[j] == '`':
            j += 1
        runs.setdefault(j - i, []).append(i)
        i = j
    run_ptr = dict.fromkeys(runs, 0)
    gt = _Finder(s, '>')
    quote = {'"': _Finder(s, '"'), "'": _Finder(s, "'"), ')': _Finder(s, ')')}
    close_bracket = _Finder(s, ']')
    comment_end = _Finder(s, '-->')
    stack: list[tuple[int, bool, int]] = []   # (offset of '[', is image, len(events) then)
    dead = 0      # the `[` among the first `dead` of the stack sit before a link: no link holds a link
    i = 0
    while i < n:
        ch = s[i]
        if ch == '\\' and i + 1 < n and s[i + 1] in _ASCII_PUNCT:
            if want_text:
                events.append(s[i + 1])
            i += 2
            continue
        if ch == '`':
            j = i
            while j < n and s[j] == '`':
                j += 1
            k = j - i
            starts = runs.get(k, ())
            p = run_ptr.get(k, 0)
            while p < len(starts) and starts[p] <= i:
                p += 1
            run_ptr[k] = p
            if p < len(starts):
                if want_text:
                    events.append(s[j:starts[p]].replace('\n', ' ').strip(' '))
                i = starts[p] + k
            else:
                if want_text:
                    events.append(s[i:j])
                i = j
            continue
        if ch == '<':
            if s.startswith('<!--', i):
                end = comment_end.next(i + 4)
                if end != _INF:
                    i = int(end) + 3
                    continue
            k = gt.next(i + 1) if i + 1 < n and (s[i + 1].isalpha() or s[i + 1] == '/') else _INF
            if k != _INF and k - i <= _MAX_TAG:
                k = int(k)
                body = s[i + 1:k]
                if _SCHEME_RE.match(body) and not any(c <= ' ' for c in body):
                    if want_text:
                        events.append(body)
                    i = k + 1
                    continue
                if _TAG_NAME_RE.match(body):
                    if not want_text:
                        for m in _ATTR_RE.finditer(body):
                            g = next(k for k in (2, 3, 4) if m.group(k) is not None)
                            value = html.unescape(m.group(g))
                            attr = m.group(1).lower()
                            if attr in ('href', 'src'):
                                events.append(('link', i, value, i + 1 + m.start(g), i + 1 + m.end(g),
                                               attr == 'src', True))
                            else:
                                events.append(('anchor', i, value))
                    i = k + 1
                    continue
            if want_text:
                events.append(ch)
            i += 1
            continue
        if ch == '!' and i + 1 < n and s[i + 1] == '[':
            stack.append((i + 1, True, len(events)))
            i += 2
            continue
        if ch == '[':
            stack.append((i, False, len(events)))
            i += 1
            continue
        if ch == ']' and stack:
            _open, is_image, mark = stack.pop()
            live = is_image or len(stack) >= dead
            dead = min(dead, len(stack))
            nxt = s[i + 1] if i + 1 < n else ''
            if not live:
                pass
            elif nxt == '(':
                got = _parse_destination(s, i + 2, n, gt, quote)
                if got is not None:
                    dest, end, d0, d1 = got
                    if want_text:
                        if is_image:
                            del events[mark:]
                    else:
                        events.append(('link', i, _decode_entities(_UNESCAPE_RE.sub(r'\1', dest)),
                                       d0, d1, is_image, False))
                    if not is_image:
                        dead = len(stack)
                    i = end
                    continue
            elif nxt == '[':
                k = close_bracket.next(i + 2)
                if k != _INF and k - i <= _MAX_LABEL + 2:
                    if want_text and is_image:
                        del events[mark:]
                    i = int(k) + 1
                    continue
            i += 1
            continue
        if want_text:
            if ch in '*':
                i += 1
                continue
            if ch == '_':
                j = i
                while j < n and s[j] == '_':
                    j += 1
                before = s[i - 1] if i > 0 else ' '
                after = s[j] if j < n else ' '
                # Inside a word, or standing alone, an underscore is text.
                if (_is_word(before) and _is_word(after)) or (before <= ' ' and after <= ' '):
                    events.append(s[i:j])
                i = j
                continue
            events.append(' ' if ch == '\n' else ch)
        i += 1


# ── One file ─────────────────────────────────────────────────────────────────

class Span(NamedTuple):
    """Where a link's destination is written: `lines[line - 1][start:end]`."""
    line: int        # 1-based
    start: int
    end: int
    dest: str        # the destination, escapes and entities decoded
    embedded: bool   # an image or an HTML `src`: shown in the page, not followed
    html: bool       # written as an HTML attribute value, not as Markdown


class Doc:
    """The anchors a Markdown file defines and the links it makes."""

    def __init__(self, text: str) -> None:
        self.anchors: set[str] = set()
        self.headings: list[tuple[int, int, str, str]] = []   # (line, level, text, anchor)
        self.links: list[tuple[int, str]] = []                # (line, destination)
        self.spans: list[Span] = []                           # the same links, with where each is written
        self._slugger = Slugger()
        self._parse(text)

    def _heading(self, lineno: int, level: int, src: str) -> None:
        text = heading_text(src)
        anchor = self._slugger.add(text)
        self.anchors.add(anchor)
        self.headings.append((lineno, level, text, anchor))

    def _block(self, lines: list[tuple[int, str, int]]) -> None:
        """`lines` are (line number, text, column of the text in its line)."""
        if not lines:
            return
        text = '\n'.join(t for _n, t, _c in lines)
        starts: list[int] = []
        pos = 0
        for _n, t, _c in lines:
            starts.append(pos)
            pos += len(t) + 1
        events: list = []
        _scan_inline(text, events)
        k = 0
        for ev in events:
            offset, value = ev[1], ev[2]
            while k + 1 < len(starts) and starts[k + 1] <= offset:
                k += 1
            if ev[0] == 'link':
                self.links.append((lines[k][0], value))
                # A destination sits on one line, at or after the `](` or the
                # `<` the event is counted from.
                d0, d1 = ev[3], ev[4]
                j = k
                while j + 1 < len(starts) and starts[j + 1] <= d0:
                    j += 1
                shift = lines[j][2] - starts[j]
                self.spans.append(Span(lines[j][0], d0 + shift, d1 + shift, value, ev[5], ev[6]))
            else:
                self.anchors.add(value)

    def _parse(self, text: str) -> None:
        block: list[tuple[int, str, int]] = []
        para: list[str] = []       # the plain paragraph a setext underline would close
        plain = True               # no line of `para` sat in a quote or a list item
        fence: tuple[str, int] | None = None
        in_comment = False

        def flush() -> None:
            nonlocal block, para, plain
            self._block(block)
            block, para, plain = [], [], True

        for lineno, raw in enumerate(text.split('\n'), start=1):
            line = raw.rstrip('\r')
            if fence is not None:
                m = _FENCE_RE.match(line)
                if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1] and not m.group(2).strip():
                    fence = None
                continue
            if in_comment:
                in_comment = '-->' not in line
                continue
            # A block quote or a list item holds blocks of its own.
            pos = 0
            marked = starts_item = False
            for _ in range(_MAX_NESTING):
                m = _QUOTE_RE.match(line, pos)
                if m:
                    pos, marked = m.end(), True
                    continue
                m = _LIST_RE.match(line, pos)
                if m:
                    pos, marked, starts_item = m.end(), True, True
                    continue
                break
            body = line[pos:]
            if not body.strip():
                flush()
                continue
            m = _FENCE_RE.match(body)
            if m and not (m.group(1)[0] == '`' and '`' in m.group(2)):
                flush()
                fence = (m.group(1)[0], len(m.group(1)))
                continue
            m = _ATX_RE.match(body)
            if m:
                flush()
                src = (m.group(2) or '').rstrip(' \t')
                stripped = src.rstrip('#')
                if stripped != src and (not stripped or stripped[-1] in ' \t'):
                    src = stripped.rstrip(' \t')
                self._heading(lineno, len(m.group(1)), src)
                self._block([(lineno, src, pos + max(m.start(2), 0))])
                continue
            if para and plain and not marked:
                m = _SETEXT_RE.match(body)
                if m:
                    self._heading(lineno - len(para), 1 if m.group(1)[0] == '=' else 2, '\n'.join(para))
                    flush()
                    continue
            if not para:
                # An HTML comment that opens a block runs to the line with its end.
                if body.lstrip().startswith('<!--'):
                    flush()
                    in_comment = '-->' not in body
                    continue
                m = _REF_DEF_RE.match(body)
                if m and not m.group(1).startswith('^'):
                    dest = m.group(2)
                    d0, d1 = pos + m.start(2), pos + m.end(2)
                    if dest.startswith('<') and dest.endswith('>'):
                        dest = dest[1:-1]
                        d0, d1 = d0 + 1, d1 - 1
                    self.links.append((lineno, dest))
                    self.spans.append(Span(lineno, d0, d1, dest, False, False))
                    continue
            is_row = body.lstrip().startswith('|')
            if starts_item or is_row:
                flush()
            block.append((lineno, body, pos))
            if is_row:
                flush()
            else:
                para.append(body.strip())
                plain = plain and not marked
        flush()


# ── The check ────────────────────────────────────────────────────────────────

def read_text(root: str, rel: str) -> tuple[str | None, str | None]:
    """The text of a doc, or what is wrong with the file."""
    path = os.path.join(root, rel)
    if os.path.islink(path):
        return None, 'is a symbolic link; a doc is a regular file'
    try:
        if os.path.getsize(path) > _MAX_DOC_BYTES:
            return None, f'is larger than {_MAX_DOC_BYTES // 1024} KiB; a doc that size is not checked'
        with open(path, 'rb') as fh:
            data = fh.read()
    except OSError as err:
        return None, f'cannot be read ({err.strerror or err})'
    try:
        return data.decode('utf-8'), None
    except UnicodeDecodeError:
        return None, 'is not UTF-8'


def _read_doc(root: str, rel: str) -> tuple[Doc | None, str | None]:
    text, problem = read_text(root, rel)
    return (Doc(text) if text is not None else None), problem


def check_doc_links(root: str | None = None) -> list[str]:
    root = root or _REPO
    files = checkout_files(root)
    present = set(files)
    dirs: set[str] = set()
    for rel in files:
        parts = rel.split('/')
        for k in range(1, len(parts)):
            dirs.add('/'.join(parts[:k]))
    violations: list[str] = []
    docs: dict[str, Doc | None] = {}

    def doc_of(rel: str) -> Doc | None:
        if rel not in docs:
            doc, problem = _read_doc(root, rel)
            docs[rel] = doc
            if problem:
                violations.append(f'{rel}: {problem}')
        return docs[rel]

    for rel in files:
        if not rel.lower().endswith(_MD_EXT):
            continue
        if rel.split('/')[0] == _PAGES_ROOT:
            violations.append(
                f'{rel}: a Markdown file under {_PAGES_ROOT}/ is published with the app '
                f'(GitHub Pages root); docs go under wiki/'
            )
            continue
        if not is_doc(rel):
            continue
        doc = doc_of(rel)
        if doc is None:
            continue
        here = os.path.dirname(rel)
        for lineno, dest in doc.links:
            target = dest.strip()
            where = f'{rel}:{lineno}: link to {dest!r}'
            if not target:
                violations.append(f'{where}: empty target')
                continue
            if _SCHEME_RE.match(target) or target.startswith('//'):
                continue
            path, _hash, frag = target.partition('#')
            path = unquote(path.partition('?')[0])
            frag = unquote(frag)
            if not path:
                dest_rel = rel
            else:
                joined = path.lstrip('/') if path.startswith('/') else os.path.join(here, path)
                dest_rel = os.path.normpath(joined).replace(os.sep, '/')
                if dest_rel == '.':
                    dest_rel = ''
                if dest_rel.startswith('../') or dest_rel == '..' or os.path.isabs(dest_rel):
                    violations.append(f'{where}: points outside the repository')
                    continue
            if dest_rel in present:
                if frag and dest_rel.lower().endswith(_MD_EXT):
                    other = doc_of(dest_rel) if dest_rel != rel else doc
                    if other is not None and frag not in other.anchors:
                        violations.append(f'{where}: no heading in {dest_rel} has the anchor #{frag}')
            elif dest_rel == '' or dest_rel in dirs:
                pass
            else:
                violations.append(f'{where}: {dest_rel} is not a file of the checkout')
    return violations
