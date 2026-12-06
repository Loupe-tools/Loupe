"""The built page's `script-src` is the hashes of its own script elements.

Reads a built bundle back, finds every `<script>` element the way the HTML
tokenizer does (scripts/build/csp.py), recomputes the SHA-256 of each
element's text and compares the set with `script-src`. Fails when:

- the CSP `<meta>` is missing, doubled, or comes after a script element
  (a `<meta>` policy covers only what follows it);
- `script-src` holds anything but `'sha256-…'` sources (`'unsafe-inline'`,
  `'unsafe-eval'`, `'strict-dynamic'`, a nonce, a scheme or a host), or
  `script-src-elem` / `script-src-attr` overrides it;
- an element's hash is not listed, or a listed hash belongs to no element;
- an element loads a file (`src=`) or never ends.
"""
from __future__ import annotations

import html as _html
import os
import re

from build.csp import HASH_SOURCE_RE, hash_source, script_elements
from build.gate_sources import REPO

_DEFAULT_BUNDLE = os.path.join(REPO, 'docs', 'index.html')
_META_RE = re.compile(
    r'<meta\s+http-equiv\s*=\s*"Content-Security-Policy"\s+content\s*=\s*"([^"]*)"', re.I)


def _directives(csp: str) -> list[tuple[str, list[str]]]:
    out = []
    for part in csp.split(';'):
        words = part.split()
        if words:
            out.append((words[0].lower(), words[1:]))
    return out


def check_csp_script_hash_text(page: str, label: str = 'bundle') -> list[str]:
    """Violations for the text of a built page."""
    v: list[str] = []
    # The parser's view of the document: CR LF and lone CR are LF.
    page = page.replace('\r\n', '\n').replace('\r', '\n')
    elements = script_elements(page)
    # A <meta> written inside a script's text (a string the code builds)
    # is not one of the page's.
    metas = [m for m in _META_RE.finditer(page)
             if not any(el['start'] <= m.start() < el['end'] for el in elements)]
    if len(metas) != 1:
        return [f'{label}: {len(metas)} Content-Security-Policy <meta> tags (want 1)']
    meta = metas[0]
    directives = _directives(_html.unescape(meta.group(1)))
    names = [d for d, _ in directives]
    for d in sorted(set(names)):
        if names.count(d) > 1:
            v.append(f'{label}: CSP directive {d} appears {names.count(d)} times')
    for d in ('script-src-elem', 'script-src-attr'):
        if d in names:
            v.append(f'{label}: CSP has {d}, which overrides script-src')
    if 'script-src' not in names:
        return v + [f'{label}: CSP has no script-src']
    # A browser reads the first of a repeated directive.
    sources = next(srcs for d, srcs in directives if d == 'script-src')
    listed: list[str] = []
    for src in sources:
        if HASH_SOURCE_RE.fullmatch(src):
            listed.append(src)
        else:
            v.append(f'{label}: script-src allows {src} (only the page\'s own hashes belong there)')
    if not listed:
        v.append(f'{label}: script-src lists no hashes')

    if not elements:
        v.append(f'{label}: no <script> elements found')
    hashes: dict[str, int] = {}
    for n, el in enumerate(elements, 1):
        what = f'{label}: script element {n} ({" ".join(el["attrs"]) or "no attributes"})'
        if el['at'] < meta.start():
            v.append(f'{what} comes before the CSP <meta>, which does not cover it')
        if 'src' in el['attrs']:
            v.append(f'{what} loads a file (src=)')
        if el['text'] is None:
            v.append(f'{what} never ends: its </script> is read as text')
            continue
        h = hash_source(el['text'])
        hashes.setdefault(h, n)
    listed_set = set(listed)
    for h, n in hashes.items():
        if h not in listed_set:
            v.append(f'{label}: script element {n} hashes to {h}, which script-src does not list')
    for h in listed:
        if h not in hashes:
            v.append(f'{label}: script-src lists {h}, which no script element has')
    return v


def check_csp_script_hash(bundle_path: str | None = None) -> list[str]:
    path = bundle_path or _DEFAULT_BUNDLE
    if not os.path.isfile(path):
        return [f'{path}: bundle not found (run build first)']
    # newline='' keeps CR as written; the check normalises as the parser does.
    with open(path, encoding='utf-8', newline='') as fh:
        page = fh.read()
    return check_csp_script_hash_text(page, path)
