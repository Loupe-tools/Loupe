"""Strip comments from JS and CSS without changing program text.

Comments are replaced with a single space so they keep acting as
whitespace (``return/**/1`` stays ``return 1``, not ``return1``).
Strings, template literals, and regex literals are copied through
unchanged. Deterministic: same source bytes in, same bytes out.
"""
from __future__ import annotations

# Keywords after which `/` begins a regex literal, not division.
_REGEX_KEYWORDS = frozenset({
    'return', 'throw', 'case', 'else', 'do', 'typeof', 'void', 'delete',
    'in', 'of', 'instanceof', 'yield', 'await',
})

# Single-character tokens after which an expression (and therefore a
# regex literal) may begin.
_REGEX_PUNCT = frozenset('([{,;?:+-~!*%^&|=<>')


def strip_js_comments(src: str) -> str:
    """Return ``src`` with JS comments replaced by a single space."""
    if not src:
        return src
    out: list[str] = []
    _scan_code(src, 0, len(src), out, stop_on_brace=False)
    return ''.join(out)


def strip_css_comments(src: str) -> str:
    """Return ``src`` with CSS ``/* */`` comments replaced by a space."""
    if not src or '/*' not in src:
        return src
    n = len(src)
    out: list[str] = []
    i = 0
    while i < n:
        c = src[i]
        if c in ('"', "'"):
            i = _copy_string(src, i, n, out, c)
            continue
        if c == '/' and i + 1 < n and src[i + 1] == '*':
            out.append(' ')
            i += 2
            while i + 1 < n and not (src[i] == '*' and src[i + 1] == '/'):
                if src[i] == '\n':
                    out.append('\n')
                i += 1
            i = min(n, i + 2)
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def _scan_code(src: str, i: int, end: int, out: list[str], stop_on_brace: bool) -> int:
    """Scan a code span. When ``stop_on_brace`` is set, a ``}`` that
    closes the span (brace depth 0) is left unconsumed — that's the
    end of a template ``${…}`` expression."""
    n = end
    expect_re = True
    brace = 0
    # Depth-0 `}` then a newline means the next `/…/` is a statement
    # (`function f(){}\n/a/.test(x)`). Same-line `/` after `}` stays
    # division (`x = {a:1} / 2`).
    pending_brace = False
    brace_nl = False
    while i < n:
        c = src[i]
        if c in ' \t\f\v':
            out.append(c)
            i += 1
            continue
        if c == '\r' or c == '\n':
            out.append(c)
            if pending_brace:
                brace_nl = True
                pending_brace = False
            i += 1
            continue
        if c == '/' and i + 1 < n:
            nxt = src[i + 1]
            if nxt == '/':
                out.append(' ')
                i += 2
                while i < n and src[i] != '\n':
                    i += 1
                continue
            if nxt == '*':
                # Keep newlines so a shipped stack trace still points at
                # the same source line. Other comment text becomes one space.
                out.append(' ')
                i += 2
                while i + 1 < n and not (src[i] == '*' and src[i + 1] == '/'):
                    if src[i] == '\n':
                        out.append('\n')
                    i += 1
                i = min(n, i + 2)
                continue
            if expect_re or brace_nl:
                i = _copy_regex(src, i, n, out)
                expect_re = False
                brace_nl = False
                pending_brace = False
                continue
            if nxt == '=':
                out.append('/=')
                i += 2
                expect_re = True
                brace_nl = False
                pending_brace = False
                continue
            out.append('/')
            i += 1
            expect_re = True
            brace_nl = False
            pending_brace = False
            continue
        brace_nl = False
        pending_brace = False
        if c in ('"', "'"):
            i = _copy_string(src, i, n, out, c)
            expect_re = False
            continue
        if c == '`':
            i = _copy_template(src, i, n, out)
            expect_re = False
            continue
        if c.isdigit() or (c == '.' and i + 1 < n and src[i + 1].isdigit()):
            i = _copy_number(src, i, n, out)
            expect_re = False
            continue
        if c.isalpha() or c == '_' or c == '$' or ord(c) > 127:
            i, word = _copy_ident(src, i, n, out)
            expect_re = word in _REGEX_KEYWORDS
            continue
        # Punctuation.
        if c == '}':
            if stop_on_brace and brace == 0:
                return i
            out.append(c)
            if brace > 0:
                brace -= 1
            i += 1
            expect_re = False
            # Statement-boundary only when this closes to depth 0.
            # Same-line `/` is still division until a newline lands.
            pending_brace = brace == 0
            brace_nl = False
            continue
        if c == '{':
            out.append(c)
            brace += 1
            i += 1
            expect_re = True
            continue
        if c == '.' and i + 1 < n and src[i + 1] == '.':
            # `...` — spread / rest. An expression may follow.
            out.append('...')
            i += 3
            expect_re = True
            continue
        if c == '?' and i + 1 < n and src[i + 1] == '?':
            out.append('??')
            i += 2
            expect_re = True
            continue
        if c == '?' and i + 1 < n and src[i + 1] == '.':
            out.append('?.')
            i += 2
            expect_re = False
            continue
        if c == '=' and i + 1 < n and src[i + 1] == '>':
            out.append('=>')
            i += 2
            expect_re = True
            continue
        if c in '+-' and i + 1 < n and src[i + 1] == c:
            # `++` / `--`. Prefix (expect_re already) still expects an
            # expression; postfix does not.
            prefix = expect_re
            out.append(c)
            out.append(c)
            i += 2
            expect_re = prefix
            continue
        if c in ('&', '|') and i + 1 < n and src[i + 1] == c:
            out.append(c)
            out.append(c)
            i += 2
            expect_re = True
            continue
        if c == '=' and i + 1 < n and src[i + 1] == '=':
            # `==` / `===` — comparison, expression follows.
            out.append('=')
            i += 1
            while i < n and src[i] == '=':
                out.append('=')
                i += 1
            expect_re = True
            continue
        if c in ('!', '<', '>') and i + 1 < n and src[i + 1] == '=':
            out.append(c)
            out.append('=')
            i += 2
            if i < n and src[i] == '=':
                out.append('=')
                i += 1
            expect_re = True
            continue
        out.append(c)
        i += 1
        expect_re = c in _REGEX_PUNCT
    return i


def _copy_string(src: str, i: int, end: int, out: list[str], quote: str) -> int:
    out.append(src[i])
    i += 1
    while i < end:
        c = src[i]
        out.append(c)
        if c == '\\' and i + 1 < end:
            out.append(src[i + 1])
            i += 2
            continue
        i += 1
        if c == quote:
            break
        if c == '\n' and quote != '`':
            break
    return i


def _copy_template(src: str, i: int, end: int, out: list[str]) -> int:
    out.append('`')
    i += 1
    while i < end:
        c = src[i]
        if c == '\\' and i + 1 < end:
            out.append(c)
            out.append(src[i + 1])
            i += 2
            continue
        if c == '`':
            out.append(c)
            return i + 1
        if c == '$' and i + 1 < end and src[i + 1] == '{':
            out.append('${')
            i += 2
            i = _scan_code(src, i, end, out, stop_on_brace=True)
            if i < end and src[i] == '}':
                out.append('}')
                i += 1
            continue
        out.append(c)
        i += 1
    return i


def _copy_regex(src: str, i: int, end: int, out: list[str]) -> int:
    out.append('/')
    i += 1
    in_class = False
    while i < end:
        c = src[i]
        if c == '\\' and i + 1 < end:
            out.append(c)
            out.append(src[i + 1])
            i += 2
            continue
        if c == '\n':
            # Unterminated regex — don't swallow the rest of the file.
            return i
        out.append(c)
        i += 1
        if c == '[':
            in_class = True
        elif c == ']' and in_class:
            in_class = False
        elif c == '/' and not in_class:
            while i < end and (src[i].isalpha() or src[i] == '_'):
                out.append(src[i])
                i += 1
            return i
    return i


def _copy_number(src: str, i: int, end: int, out: list[str]) -> int:
    # Enough to skip past a numeric literal so a trailing `/` is division
    # or a comment, not part of the number. Not a full numeric grammar.
    if i + 1 < end and src[i] == '0' and src[i + 1] in 'xXoObB':
        out.append(src[i])
        out.append(src[i + 1])
        i += 2
        while i < end and (src[i].isalnum() or src[i] == '_'):
            out.append(src[i])
            i += 1
        return i
    while i < end and (src[i].isdigit() or src[i] in '._eE'):
        out.append(src[i])
        if src[i] in 'eE' and i + 1 < end and src[i + 1] in '+-':
            out.append(src[i + 1])
            i += 2
            continue
        i += 1
    return i


def _copy_ident(src: str, i: int, end: int, out: list[str]) -> tuple[int, str]:
    start = i
    i += 1
    while i < end:
        c = src[i]
        if c.isalnum() or c == '_' or c == '$' or ord(c) > 127:
            i += 1
            continue
        break
    word = src[start:i]
    out.append(word)
    return i, word
