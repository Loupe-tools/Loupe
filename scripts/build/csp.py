"""The page's Content-Security-Policy and the hashes of its script elements.

`script-src` is the SHA-256 of every `<script>` element the build emits,
run at load or not: the app blocks, the classic vendor scripts, the theme
bootstrap in `<head>`, and each `text/plain` lazy slot, whose text
`LoupeLazy` copies unchanged into a new inline script. Markup that reaches
the page some other way (an inline handler, a `javascript:` URL, a script
element with any other text) is refused by the browser.

A hash covers the element's text as the browser reads it, so the text is
put through what the HTML parser does to it first: CR LF and lone CR become
LF, and a NUL in script data becomes U+FFFD. Where the element ends is
where the tokenizer ends it (`script_end`); the build refuses a block that
would end anywhere but at its own end tag (`script_data_problem`).

Used by scripts/build.py (to write the CSP) and by the `csp-script-hash`
gate (scripts/build/gates/csp_script_hash.py), which reads the built page
back and recomputes every hash.
"""
from __future__ import annotations

import base64
import hashlib
import re

# The directives in the order they are written. `script-src` is filled in
# with the hashes. Changing any of them is a security-relevant default:
# update SECURITY.md § Full Content-Security-Policy in the same commit.
PAGE_CSP_DIRECTIVES = (
    ('default-src', "'none'"),
    ('style-src', "'unsafe-inline'"),
    ('script-src', None),
    ('img-src', 'data: blob:'),
    ('frame-src', 'blob:'),
    ('worker-src', 'blob:'),
    ('form-action', "'none'"),
    ('base-uri', "'none'"),
    ('object-src', "'none'"),
)

HASH_SOURCE_RE = re.compile(r"'sha256-[A-Za-z0-9+/]{43}='")


def parser_text(body: str) -> str:
    """The text of a script element as the HTML parser leaves it."""
    return body.replace('\r\n', '\n').replace('\r', '\n').replace('\0', '\ufffd')


def hash_source(body: str) -> str:
    """The CSP source that allows a script element with this text."""
    digest = hashlib.sha256(parser_text(body).encode('utf-8')).digest()
    return "'sha256-" + base64.b64encode(digest).decode('ascii') + "'"


def page_csp(script_sources: list[str]) -> str:
    if not script_sources:
        raise ValueError('page_csp: no script hashes')
    parts = []
    for name, value in PAGE_CSP_DIRECTIVES:
        parts.append(name + ' ' + (' '.join(script_sources) if value is None else value) + ';')
    return ' '.join(parts)


# ── The HTML tokenizer's script data states ─────────────────────────────────
# A script's text is read in states of its own: `<!--` enters "escaped",
# `-->` leaves it, and `<script` followed by a space, `/` or `>` while
# escaped enters "double escaped", where `</script>` goes back to escaped
# instead of ending the element. Only `</script` followed by whitespace, `/`
# or `>` ends it, in script data or escaped (WHATWG HTML § 13.2.5.4 ff.).

_ENDS = '\t\n\f />'


def _alpha_run(s: str, k: int) -> int:
    n = len(s)
    while k < n and ('a' <= s[k] <= 'z' or 'A' <= s[k] <= 'Z'):
        k += 1
    return k


def script_end(html: str, start: int) -> int:
    """Index of the `</script` that ends the element whose text starts at
    `start` (just after its start tag), or -1 when nothing ends it."""
    s = html
    n = len(s)
    i = start
    state = 'data'
    dd = -2     # the next `-->` at or after i, found once and reused
    while i < n:
        if state == 'data':
            j = s.find('<', i)
            if j < 0:
                return -1
            if s.startswith('/', j + 1):
                k = _alpha_run(s, j + 2)
                if s[j + 2:k].lower() == 'script' and k < n and s[k] in _ENDS:
                    return j
                i = max(k, j + 2)
            elif s.startswith('!--', j + 1):
                # `<!--` leaves the tokenizer in "escaped dash dash": the
                # two dashes may be the start of the `-->` that leaves it.
                state, i = 'escaped', j + 2
            else:
                i = j + 1
            continue
        # Escaped or double escaped: `-->` (only that: `--!>` closes a
        # comment, not these states) goes back to script data, and `<` may
        # start an end tag or `<script`.
        if dd != -1 and dd < i:
            dd = s.find('-->', i)
        j = s.find('<', i)
        if j < 0 and dd < 0:
            return -1
        if dd >= 0 and (j < 0 or dd < j):
            state, i = 'data', dd + 3
            continue
        # `<` in escaped or double escaped.
        if s.startswith('/', j + 1):
            k = _alpha_run(s, j + 2)
            is_script = s[j + 2:k].lower() == 'script' and k < n and s[k] in _ENDS
            if state == 'escaped':
                if is_script:
                    return j
                i = max(k, j + 2)
            else:
                if is_script:
                    state = 'escaped'
                    i = k + 1
                elif k > j + 2 and k < n and s[k] in _ENDS:
                    i = k + 1
                else:
                    i = max(k, j + 2)
        elif state == 'escaped' and j + 1 < n and s[j + 1].isascii() and s[j + 1].isalpha():
            k = _alpha_run(s, j + 1)
            if k < n and s[k] in _ENDS:
                if s[j + 1:k].lower() == 'script':
                    state = 'double'
                i = k + 1
            else:
                i = k
        else:
            i = j + 1
    return -1


def script_data_problem(body: str):
    """None when an element with this text ends at its own end tag, else
    (offset, why)."""
    end = script_end(body + '</script>', 0)
    if end == len(body):
        return None
    if end < 0:
        return (len(body), 'a <!-- without --> then <script leaves the block "double escaped": '
                           'its </script> would not end it')
    return (end, '</script> ends the block early')


class ScriptElements:
    """Collects the script elements the build emits, in document order."""

    def __init__(self) -> None:
        self._bodies: list[str] = []

    def element(self, body: str, what: str, attrs: str = '') -> str:
        problem = script_data_problem(body)
        if problem:
            at, why = problem
            raise SystemExit('build: ' + what + ': ' + why + ' (near: '
                             + repr(body[max(0, at - 80):at + 40]) + ')')
        self._bodies.append(body)
        return '<script' + attrs + '>' + body + '</script>'

    def __len__(self) -> int:
        return len(self._bodies)

    def hash_sources(self) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for body in self._bodies:
            h = hash_source(body)
            if h not in seen:
                seen.add(h)
                out.append(h)
        return out


# ── Reading a built page back ───────────────────────────────────────────────
_START_RE = re.compile(r'<script(?=[\t\n\f />])', re.I)
_ATTR_RE = re.compile(r'([^\s"\'=/>]+)(?:\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+))?')


def _tag_end(s: str, k: int) -> int:
    """Index of the `>` that closes a start tag whose attributes begin at k."""
    n = len(s)
    while k < n:
        c = s[k]
        if c == '>':
            return k
        if c == '"' or c == "'":
            e = s.find(c, k + 1)
            if e < 0:
                return -1
            k = e + 1
        else:
            k += 1
    return -1


def _comment_end(s: str, c: int) -> int:
    """Index just past the comment that starts with `<!--` at c, or -1.
    `<!-->` and `<!--->` end at once; else `-->` or `--!>` ends it."""
    if s.startswith('>', c + 4):
        return c + 5
    if s.startswith('->', c + 4):
        return c + 6
    a, b = s.find('-->', c + 4), s.find('--!>', c + 4)
    if a < 0 and b < 0:
        return -1
    if b < 0 or (0 <= a < b):
        return a + 3
    return b + 4


def script_elements(html: str) -> list[dict]:
    """Every script element of `html`, which has its line endings normalised
    already: the offset of its start tag (`at`), of its text (`start`,
    `end`), its attribute names and its text (None when nothing ends it).
    Comments outside scripts are skipped. Linear in the length of the page."""
    s = html
    n = len(s)
    out: list[dict] = []
    i = 0
    c = -2
    while i < n:
        m = _START_RE.search(s, i)
        if c != -1 and c < i:
            c = s.find('<!--', i)
        if c >= 0 and (not m or c < m.start()):
            i = _comment_end(s, c)
            if i < 0:
                break
            continue
        if not m:
            break
        gt = _tag_end(s, m.end())
        if gt < 0:
            out.append({'at': m.start(), 'start': n, 'end': n, 'attrs': [], 'text': None})
            break
        attrs = [a.lower() for a in _ATTR_RE.findall(s[m.end():gt])]
        end = script_end(s, gt + 1)
        if end < 0:
            out.append({'at': m.start(), 'start': gt + 1, 'end': n, 'attrs': attrs, 'text': None})
            break
        out.append({'at': m.start(), 'start': gt + 1, 'end': end, 'attrs': attrs, 'text': s[gt + 1:end]})
        close = _tag_end(s, end)
        i = (close + 1) if close >= 0 else n
    return out
