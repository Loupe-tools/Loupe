#!/usr/bin/env python3
"""Build script: assembles loupe.html from source files.

Reproducible-build support
--------------------------
Given a fixed commit, `python scripts/build.py` produces byte-identical
output. JS and CSS comments are stripped (replaced with whitespace;
identifiers are not renamed). The only time-derived byte in the bundle
is the embedded ``LOUPE_VERSION`` string, which is resolved in this order:

  1. ``SOURCE_DATE_EPOCH``  (the reproducible-builds.org standard) — used
     verbatim if set. This is the path CI takes at release time.
  2. The commit-author timestamp of ``HEAD`` in the current git checkout —
     used automatically when step 1 is unset. This makes local contributor
     builds deterministic too (two contributors at the same commit get the
     same bundle bytes), without anyone having to remember an env var.
  3. Wall-clock ``datetime.now()`` — last-resort fallback for source
     archives that are not a git checkout.

See SECURITY.md § Reproducible Build for the full recipe and non-goals.
"""
import argparse
import os
import subprocess
import sys
from datetime import datetime, timezone

# scripts/build.py → repo root is the parent of this file's directory.
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Local helper modules live alongside build.py in scripts/.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build.strip_comments import strip_css_comments, strip_js_comments
from build.ui_assets import favicon_data_uri, icon, icons_js_const, logo

# ── --test-api flag ──────────────────────────────────────────────────────────
# When set, the build:
#   * appends `src/app/app-test-api.js` to APP_JS_FILES so the
#     `window.__loupeTest` test surface is wired up,
#   * prepends `const __LOUPE_TEST_API__ = true;` to Block 1 so other code
#     can statically detect the test build (and so the leak-gate has a
#     unique sentinel string to search for in the released bundle),
#   * writes the output to `docs/index.test.html` instead of
#     `docs/index.html`.
#
# This bundle is NEVER deployed to Pages and NEVER signed for release — the
# release pipeline (.github/workflows/release.yml + signed Sigstore artefact)
# only ever consumes `docs/index.html`. See `_check_no_test_api_in_release`
# below for the defence-in-depth gate that confirms the test-api markers
# never reach the released bundle.
_argparser = argparse.ArgumentParser(
    description='Build Loupe — emits docs/index.html (release) or '
                'docs/index.test.html (with --test-api, never released).',
)
_argparser.add_argument(
    '--test-api', action='store_true',
    help='Emit docs/index.test.html with window.__loupeTest exposed. '
         'Never ship — see scripts/build.py header comment.',
)
# `parse_known_args` so a future `python make.py build` orchestrator pass-
# through still works (make.py invokes this script with no extra args today).
_argparser.add_argument(
    '--node', action='store_true',
    help='Emit dist/loupe-mcp.js (the Node MCP server and command line) '
         'instead of the page. See scripts/build/node_bundle.py.',
)
_args, _unknown = _argparser.parse_known_args()
TEST_API = bool(_args.test_api)
NODE_BUILD = bool(_args.node)

_epoch = os.environ.get('SOURCE_DATE_EPOCH')
if not _epoch:
    # Git-checkout fallback: use HEAD's commit-author timestamp so local
    # builds are reproducible without the contributor having to export
    # SOURCE_DATE_EPOCH themselves. Silently falls through to wall-clock
    # time if this isn't a git checkout or git isn't on PATH.
    try:
        _res = subprocess.run(
            ['git', 'log', '-1', '--format=%ct', 'HEAD'],
            cwd=BASE, capture_output=True, text=True, timeout=5, check=False,
        )
        _out = _res.stdout.strip()
        if _res.returncode == 0 and _out.isdigit():
            _epoch = _out
    except (OSError, subprocess.TimeoutExpired):
        pass

if _epoch:
    VERSION = datetime.fromtimestamp(int(_epoch), tz=timezone.utc).strftime('%Y%m%d.%H%M')
else:
    VERSION = datetime.now().strftime('%Y%m%d.%H%M')

def read(rel):
    with open(os.path.join(BASE, rel), 'r', encoding='utf-8') as f:
        text = f.read()
    # Shipped JS drops comments (replaced with whitespace) so loupe.html
    # is smaller to download and parse. Identifiers and layout stay.
    # Source files are untouched — gates and unit tests read them directly.
    # Vendor blobs are already minified and must not be re-scanned.
    if rel.startswith('src/') and rel.endswith('.js'):
        return strip_js_comments(text)
    return text

jszip        = read('vendor/jszip.min.js')
xlsx_js      = read('vendor/xlsx.full.min.js')
pdf_js       = read('vendor/pdf.min.js')
pdf_wrk_js   = read('vendor/pdf.worker.min.js')
highlight_js = read('vendor/highlight.min.js')
utif_js      = read('vendor/utif.min.js')
exifr_js     = read('vendor/exifr.min.js')
tldts_js     = read('vendor/tldts.min.js')
# Strip the sourceMappingURL comment — the map file doesn't exist inside the
# single-file build, so the browser would 404 and log a console error.
import re as _re
tldts_js = _re.sub(r'\n?//[#@]\s*sourceMappingURL=\S+', '', tldts_js)
pako_js      = read('vendor/pako.min.js')
lzma_js      = read('vendor/lzma-d-min.js')
jsqr_js      = read('vendor/jsqr.min.js')

# HTML ends a <script> at the first </script>, including type=text/plain
# lazy slots. A vendor that contains that sequence would truncate the
# bundle. Fail here instead of shipping a half-parsed page.
for _slot_name, _slot_src in (
    ('jszip', jszip), ('xlsx', xlsx_js), ('pdf', pdf_js),
    ('pdf-worker', pdf_wrk_js), ('hljs', highlight_js),
    ('utif', utif_js), ('exifr', exifr_js), ('tldts', tldts_js),
    ('pako', pako_js), ('lzma', lzma_js), ('jsqr', jsqr_js),
):
    if _slot_src and '</script' in _slot_src.lower():
        raise SystemExit(
            'build: vendor ' + _slot_name + ' contains </script> and would '
            'truncate the HTML bundle'
        )

# ── Bundled GeoIP IPv4-country binary ───────────────────────────────────────
# `vendor/geoip-country-ipv4.bin` is a hand-rolled fixed-record binary
# produced by `scripts/fetch_geoip.py` from the five RIR delegated-stats
# files (a public-domain source — no licence friction). 850 KB raw → 1.13 MB
# base64. Inlined as a JS string constant so `src/geoip/bundled-geoip.js`
# can decode it at module load and answer IPv4 → ISO-2 lookups offline.
# See `VENDORED.md` (Generated vendored assets) for the regenerate vs
# upgrade distinction; see `scripts/fetch_geoip.py` for the pipeline.
import base64 as _base64
with open(os.path.join(BASE, 'vendor', 'geoip-country-ipv4.bin'), 'rb') as _gf:
    _geoip_b64 = _base64.b64encode(_gf.read()).decode('ascii')
geoip_bundle_js = f"const __GEOIP_BUNDLE_B64 = '{_geoip_b64}';\n"

# CSS files — concatenated in order.
# Each optional theme overlay lives in src/styles/themes/<id>.css and contains
# `body.theme-<id> { … }` rules that layer on top of the base palette.
# To add a new theme: drop a file here AND add a row to the THEMES array in
# src/app/app-ui.js. No other wiring required.
CSS_FILES = [
    'src/styles/core.css',
    'src/styles/viewers.css',
    'src/styles/themes/midnight.css',
    'src/styles/themes/solarized.css',
    'src/styles/themes/mocha.css',
    'src/styles/themes/latte.css',
]

css = ''.join(strip_css_comments(read(f)) for f in CSS_FILES)

# Default YARA rules — split by category, concatenated and injected as a JS constant
YARA_FILES = [
    'src/rules/office-macros.yar',
    'src/rules/script-threats.yar',
    'src/rules/document-threats.yar',
    'src/rules/windows-threats.yar',
    'src/rules/archive-threats.yar',
    'src/rules/encoding-threats.yar',
    'src/rules/network-indicators.yar',
    'src/rules/suspicious-patterns.yar',
    'src/rules/file-analysis.yar',
    'src/rules/pe-threats.yar',
    'src/rules/elf-threats.yar',
    'src/rules/macho-threats.yar',
    'src/rules/jar-threats.yar',
    'src/rules/svg-threats.yar',
    'src/rules/osascript-threats.yar',
    'src/rules/plist-threats.yar',
    'src/rules/clickonce-threats.yar',
    'src/rules/msix-threats.yar',
    'src/rules/browserext-threats.yar',
    'src/rules/macos-installer-threats.yar',
    'src/rules/npm-threats.yar',
    'src/rules/wasm-threats.yar',
    'src/rules/pcap-threats.yar',
    'src/rules/discovery-threats.yar',
    'src/rules/reassembled-payloads.yar',
]

YARA_CATEGORIES = {
    'src/rules/office-macros.yar': 'Office Macros',
    'src/rules/script-threats.yar': 'Script',
    'src/rules/document-threats.yar': 'Document',
    'src/rules/windows-threats.yar': 'Windows',
    'src/rules/archive-threats.yar': 'Archive',
    'src/rules/encoding-threats.yar': 'Encoding',
    'src/rules/network-indicators.yar': 'Network Indicators',
    'src/rules/suspicious-patterns.yar': 'Suspicious Patterns',
    'src/rules/file-analysis.yar': 'File Analysis',
    'src/rules/pe-threats.yar': 'PE',
    'src/rules/elf-threats.yar': 'ELF',
    'src/rules/macho-threats.yar': 'Mach-O',
    'src/rules/jar-threats.yar': 'JAR',
    'src/rules/svg-threats.yar': 'SVG',
    'src/rules/osascript-threats.yar': 'AppleScript/JXA',
    'src/rules/plist-threats.yar': 'Property List',
    'src/rules/clickonce-threats.yar': 'ClickOnce',
    'src/rules/msix-threats.yar': 'MSIX / APPX',
    'src/rules/browserext-threats.yar': 'Browser Extension',
    'src/rules/macos-installer-threats.yar': 'macOS Installer',
    'src/rules/npm-threats.yar': 'npm',
    'src/rules/wasm-threats.yar': 'WebAssembly',
    'src/rules/pcap-threats.yar': 'Packet Capture',
    'src/rules/discovery-threats.yar': 'Discovery',
    'src/rules/reassembled-payloads.yar': 'Reassembled Payloads',
}

# ── File-level `applies_to` injection ──────────────────────────────────────
#
# `YaraEngine` (src/yara-engine.js) supports `meta: applies_to = "..."` per-rule
# gates that short-circuit a rule when the host-detected file format
# (`formatTag`, computed in `render-route.js`) doesn't match. Rule files where
# every rule applies to the same format register a single value here and the
# build script auto-injects `applies_to = "<value>"` into each rule's meta
# block at concatenation time. This avoids 50+ duplicated meta lines across
# files like `plist-threats.yar` / `jar-threats.yar` / `osascript-threats.yar`
# without violating the no-`//`-comments-in-.yar constraint (the injection
# happens in build.py — the source files stay comment-free).
#
# Per-rule override: if a rule already declares its own `applies_to` value the
# injection is a no-op for that rule. Rules with no `meta:` block at all get a
# fresh `meta:` block prepended with the `applies_to` line.
#
# Empty by default. Populated as rule-migration PRs land for each format-bound
# file. Group aliases (`office`, `office_ooxml`, `script`, etc.) are accepted
# — see `YaraEngine.FORMAT_PREDICATES`.
YARA_APPLIES_TO = {
    # Native binaries — every rule is anchored on the format magic. Engine-
    # level gating skips them entirely on unrelated content.
    'src/rules/pe-threats.yar':              'pe',
    'src/rules/file-analysis.yar':           'pe',
    'src/rules/elf-threats.yar':             'elf',
    'src/rules/macho-threats.yar':           'macho',
    # Format-bound document/manifest/script files. Each rule's strings are
    # specific to the named format but lacked an anchored magic-byte gate;
    # `applies_to` provides that gate at the engine level.
    'src/rules/jar-threats.yar':             'jar',
    'src/rules/svg-threats.yar':             'svg',
    'src/rules/plist-threats.yar':           'plist',
    'src/rules/osascript-threats.yar':       'scpt',
    'src/rules/clickonce-threats.yar':       'clickonce',
    'src/rules/msix-threats.yar':            'msix',
    'src/rules/browserext-threats.yar':      'browserext',
    'src/rules/npm-threats.yar':             'npm',
    # Office-macro rules cover legacy OLE (doc/xls/ppt/msg), OOXML
    # (docx/xlsx/pptx) and ODF (odt/ods/odp) hosts plus RTF (the third
    # magic 0x74725C7B in most rules). `is_office` expands to the 12
    # office-host formats; `rtf` is appended as a bare formatTag so the
    # RTF-specific OLE-object / DDE rules in the file still fire on .rtf
    # input. Without this gate the rules' `uint16(0) == 0x4B50` clause
    # would also accept any non-office ZIP container (jar/msix/npm/etc).
    'src/rules/office-macros.yar':           'is_office, rtf',
    # NB: `wasm-threats.yar` is intentionally NOT in YARA_APPLIES_TO. The
    # `Info_Contains_WebAssembly` rule must fire on embedded WASM blobs in
    # *any* container (script, PE overlay, archive entry, etc.); gating the
    # whole file with `applies_to: wasm` would suppress that. Each rule
    # already short-circuits on `uint32(0) == 0x6d736100`, so the cost on
    # non-WASM input is one i32 read per rule.
    # Mixed files — the file-level value covers the majority case; the
    # exceptional rules carry their own `applies_to` in source which the
    # injector treats as a no-op (already-set ⇒ skip).
    'src/rules/macos-installer-threats.yar': 'dmg',     # PKG_Xar_Archive overrides to "pkg"
    'src/rules/archive-threats.yar':         'zip_plain', # RAR/7z/ISO rules override
}


# Inject `applies_to = "<value>"` into every rule body in `raw` that doesn't
# already declare its own. Pure source transformation — deterministic for any
# given (raw, value) pair. No regex backtracking pathologies (uses iterative
# brace-balance scanning). Rules without a `meta:` block get one inserted as
# the first section (before `strings:` / `condition:`).
def _inject_applies_to(raw: str, value: str) -> str:
    if not value:
        return raw
    out = []
    pos = 0
    n = len(raw)
    # Match `rule <name> [: tags] {` exactly the way the engine does. We
    # walk each rule block by brace balance because the rule body itself
    # contains `{ … }` for hex strings — a naive regex would mis-end at
    # the first `}`.
    import re
    rule_hdr = re.compile(r'\brule\s+\w+\s*(?::\s*[\w\s]+)?\s*\{', re.MULTILINE)
    for m in rule_hdr.finditer(raw):
        # Emit text up to and including the opening `{`.
        out.append(raw[pos:m.end()])
        # Find the matching `}` by brace balance, skipping over string
        # literals (where braces are data, not structure). Hex-pattern
        # braces (`{ AA BB CC }`) are part of `= { … }` assignments — they
        # legitimately balance because the YARA grammar always pairs them.
        depth = 1
        i = m.end()
        in_str = False
        in_regex = False
        while i < n and depth > 0:
            ch = raw[i]
            if in_str:
                if ch == '\\' and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            elif in_regex:
                if ch == '\\' and i + 1 < n:
                    i += 2
                    continue
                if ch == '/':
                    in_regex = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == '{':
                    depth += 1
                elif ch == '}':
                    depth -= 1
                    if depth == 0:
                        break
                elif ch == '/' and i + 1 < n and raw[i + 1] not in ('/', '*'):
                    # Only treat `/` as a regex delimiter when it follows
                    # an `=` (string assignment) — anything else (e.g. a
                    # division-like token in a YARA condition) doesn't
                    # exist in this engine's grammar.
                    j = i - 1
                    while j >= 0 and raw[j] in (' ', '\t'):
                        j -= 1
                    if j >= 0 and raw[j] == '=':
                        in_regex = True
            i += 1
        if depth != 0:
            # Malformed rule block — bail and emit the rest unmodified.
            out.append(raw[m.end():])
            return ''.join(out)
        body = raw[m.end():i]
        body = _inject_applies_to_into_body(body, value)
        out.append(body)
        out.append('}')
        pos = i + 1
    out.append(raw[pos:])
    return ''.join(out)


def _inject_applies_to_into_body(body: str, value: str) -> str:
    """Insert `applies_to = "<value>"` into a single rule's body. Skips the
    rule if it already declares its own applies_to. Adds a meta: block when
    none exists. Used by `_inject_applies_to`.

    The inserted line's indent matches the surrounding meta block (some rule
    files use 4-space indent, most use 8-space) and the line is placed
    immediately after the last meta entry — any trailing blank line in the
    meta block is preserved between applies_to and strings:/condition:, so
    house style is unchanged."""
    import re
    # Already has applies_to anywhere in the body — leave the rule alone.
    if re.search(r'\bapplies_to\s*=\s*"', body):
        return body
    meta_match = re.search(r'(\bmeta\s*:)([\s\S]*?)(?=\bstrings\s*:|\bcondition\s*:|$)',
                           body, re.IGNORECASE)
    if not meta_match:
        # No meta block — synthesise one as the first section. The opening
        # newline keeps us off whatever whitespace the rule body started
        # with.
        return f'\n    meta:\n        applies_to = "{value}"\n' + body
    meta_kw = meta_match.group(1)
    meta_inner = meta_match.group(2)
    # Detect the indent used by the first existing meta entry — fall back
    # to 8 spaces when the meta block is empty. Also detect the `=` column
    # used by surrounding entries so applies_to lines up visually.
    indent = '        '
    eq_col = None  # column index where `=` should land (None ⇒ 1 space pad)
    for ln in meta_inner.splitlines():
        stripped = ln.lstrip(' \t')
        if stripped:
            cur_indent = ln[:len(ln) - len(stripped)]
            if eq_col is None:
                indent = cur_indent
            # Track the column where `=` itself sits on any meta entry;
            # this is the column the source file aligns to.
            if '=' in stripped:
                col = len(cur_indent) + stripped.index('=')
                if eq_col is None or col > eq_col:
                    eq_col = col
    if eq_col is not None:
        pad_len = max(1, eq_col - len(indent) - len('applies_to'))
    else:
        pad_len = 1
    line = f'{indent}applies_to{" " * pad_len}= "{value}"\n'
    # Split the meta block into the last non-blank line and any trailing
    # whitespace-only suffix (typically a blank line + indented spaces
    # leading to `strings:`). Insert applies_to after the content, before
    # the trailing whitespace, so the file's house style is preserved.
    m_tail = re.search(r'\n([ \t]*(?:\n[ \t]*)*)$', meta_inner)
    if m_tail:
        head = meta_inner[:m_tail.start()] + '\n'
        tail = m_tail.group(0)[1:]  # drop the leading \n we kept on `head`
        new_meta = meta_kw + head + line + tail
    else:
        new_meta = meta_kw + meta_inner + line
    return body[:meta_match.start()] + new_meta + body[meta_match.end():]


_missing_applies_to = [f for f in YARA_APPLIES_TO if f not in YARA_FILES]
if _missing_applies_to:
    raise SystemExit(
        'YARA_APPLIES_TO references files not in YARA_FILES: '
        + ', '.join(_missing_applies_to)
    )


# H8 — Category-marker robustness.
#
# The pre-H8 marker was a `// @category: <NAME>` line comment matched
# by `app-yara.js` with a free-text regex. Two failure modes:
#
#   1. A rule string literal (e.g. `$s = "// @category: Hacked"`) anywhere
#      in any concatenated `.yar` file silently truncated the previous
#      category and started a new one with the wrong name.
#   2. A rule file added to `YARA_FILES` but missing from
#      `YARA_CATEGORIES` was silently labelled `Other`.
#
# Fix: emit a sentinel block comment that the rule files are statically
# verified not to contain (`@loupe-category` is a forbidden substring in
# `.yar` source — `_check_yara_category_sentinel` enforces it), and make
# the missing-category case a hard build failure.
_YARA_CATEGORY_SENTINEL = '@loupe-category'  # must never appear in .yar source

# Every file we concatenate must have an explicit category — silent fall-
# back to "Other" hides bugs (file added to YARA_FILES but the contributor
# forgot to add it to YARA_CATEGORIES). H8.
_missing_categories = [f for f in YARA_FILES if f not in YARA_CATEGORIES]
if _missing_categories:
    raise SystemExit(
        'YARA_CATEGORIES is missing entries for: '
        + ', '.join(_missing_categories)
        + '\nAdd a row to YARA_CATEGORIES in scripts/build.py.'
    )

yar_parts = []
for f in YARA_FILES:
    cat = YARA_CATEGORIES[f]
    raw = read(f)
    # Defence in depth: refuse to emit a bundle if any rule file already
    # contains the sentinel substring (an attacker-authored rule with a
    # `$s = "/*! @loupe-category: Spoofed */"` literal would otherwise
    # spoof the category split). H8.
    if _YARA_CATEGORY_SENTINEL in raw:
        raise SystemExit(
            f'{f} contains the reserved category sentinel '
            f'"{_YARA_CATEGORY_SENTINEL}". Rule files must not embed '
            'this token in any string, identifier, or (forbidden)'
            ' comment — see scripts/build.py:_YARA_CATEGORY_SENTINEL.'
        )
    # Optional file-level `applies_to` injection. Pure source rewrite;
    # deterministic for a given (raw, value) input pair.
    applies_to_val = YARA_APPLIES_TO.get(f)
    if applies_to_val:
        raw = _inject_applies_to(raw, applies_to_val)
    yar_parts.append(f'/*! @loupe-category: {cat} */')
    yar_parts.append(raw)
yar_rules = '\n'.join(yar_parts)

# Escape backticks and backslashes for JS template literal
yar_rules_escaped = yar_rules.replace('\\', '\\\\').replace('`', '\\`').replace('${', '\\${')
default_yara_js = f'const DEFAULT_YARA_RULES = `{yar_rules_escaped}`;\n'

# `EncodedContentDetector` is split across `src/encoded-content-detector.js`
# (the class root with constructor / static tables / scan orchestrator) and
# nine helper modules under `src/decoders/` that attach instance methods via
# `Object.assign(EncodedContentDetector.prototype, {...})` and one static
# (`unwrapSafeLink`). Order matters — the class root MUST load first; the
# helpers can load in any order after that, but we keep the listing
# deterministic for byte-reproducible builds. This list is splatted into
# `JS_FILES` (main bundle) and concatenated into `_encoded_worker_bundle_src`
# (worker bundle) so the two stay in sync. See CONTRIBUTING.md →
# Encoded-content split.
# _DETECTOR_FILES — authoritative list in build/js_sources.py.
from build.js_sources import _DETECTOR_FILES, WORKER_BUNDLES  # noqa: E402



# ── Three-group JS load order (Tier 3 reorder) ───────────────────────────────
# The bundle is emitted as **three** separate `<script>` blocks (instead of
# one mega-block sitting after every vendor) so the App's drag-and-drop
# listeners can be wired before the slowest vendor compiles. The breakdown:
#
#   • EARLY_JS_FILES   — pre-App essentials. Capture-phase drag/drop/paste
#                        glue that buffers files into
#                        `window.__loupePendingDrop` /
#                        `window.__loupePendingPaste` during the cold-load
#                        window. Must beat every other inline `<script>` to
#                        the parser. Today the only entry is
#                        `src/app/early-drop-bootstrap.js`.
#   • APP_JS_FILES     — the App bundle itself (constants, helpers, every
#                        renderer, the App class + Object.assign mixins).
#                        `Object.assign(App.prototype, …)` ordering is
#                        load-bearing inside this list — see the comments
#                        on individual entries. The trailing
#                        `new App().init();` call lives at the end of
#                        `app-breadcrumbs.js` — the LAST file in this list
#                        (synchronous — no DOMContentLoaded wrapper, see
#                        comment there) so it fires after every
#                        `Object.assign(App.prototype, …)` mixin has
#                        landed its methods on the prototype.
#   • Group C — heavy renderer-only vendors (JSZip / SheetJS / pdf.js /
#                        highlight.js / UTIF / exifr / tldts / pako / LZMA
#                        / jsQR). Emitted *after* the App `<script>` so
#                        their compile cost no longer blocks
#                        `App._setupDrop()` from binding listeners. They
#                        live as plain `read()` constants in this file —
#                        see the HTML template at the bottom for ordering.
#                        `pushIOC` and the renderer dispatch are the only
#                        consumers and both fire post-load (asynchronous
#                        FileReader → RenderRoute pipeline), so by the
#                        time any of them reach into a vendor global
#                        every Group C `<script>` has parsed.
#
# Build gates iterate `EARLY_JS_FILES + APP_JS_FILES` so coverage is
# preserved across the split.
# EARLY_JS_FILES / APP_JS_FILES — authoritative list in build/js_sources.py.
from build.js_sources import APP_JS_FILES, EARLY_JS_FILES  # noqa: E402


# `--test-api` builds append the `window.__loupeTest` surface AFTER every
# regular App mixin so it can reuse `extendApp(...)` and
# `_resetNavStack` / `_loadFile` / `_yaraScanInProgress`. Strictly opt-in:
# release builds never include this file. The leak-gate
# `_check_no_test_api_in_release` (run when TEST_API is False) re-validates
# the released bundle does not contain the `__loupeTest` /
# `__LOUPE_TEST_API__` markers.
#
# Note: `new App().init();` lives at the END of `app-breadcrumbs.js` and is
# already statically embedded in that file's source — so the test-api file
# loads AFTER the kick-off statement parsed, but BEFORE the app's first
# microtask resolves (everything is synchronous on the page-load tick), so
# the `(function(){ window.__loupeTest = … })()` IIFE at the bottom of
# `app-test-api.js` is guaranteed to see `window.app` already populated.
# That's why the IIFE polls instead of capturing once — the `init()` call
# may schedule a setTimeout / requestIdleCallback before the App handle is
# observable on the timeline; polling is cheap and tolerant.
if TEST_API:
    APP_JS_FILES.append('src/app/app-test-api.js')

# ── Pre-build gates (shared with make.py; skip via LOUPE_SKIP_GATES=1) ───────
if os.environ.get('LOUPE_SKIP_GATES') != '1':
    from build.pipeline import run_pre_build_gates  # noqa: E402
    _gate_rc = run_pre_build_gates()
    if _gate_rc != 0:
        raise SystemExit(_gate_rc)

# Group A — pre-App essentials. Emitted as a standalone <script> block
# *before* the heavy renderer vendors so its drag/drop/paste handlers
# beat the slowest vendor compile to the parser. See EARLY_JS_FILES
# above for the contract.
early_drop_js = '\n'.join(read(f) for f in EARLY_JS_FILES)


# ── Worker bundles ───────────────────────────────────────────────────────────
# `src/workers/*.worker.js` modules run inside `WorkerGlobalScope` (no DOM,
# no `window`, no `app.*`). They cannot share a `<script>` block with the
# main bundle, so each worker is read here, concatenated with the helpers
# it needs (in C1: `yara-engine.js`), and emitted as a single JS template-
# literal constant. `src/worker-manager.js` materialises a Worker at
# runtime via `URL.createObjectURL(new Blob([__YARA_WORKER_BUNDLE_SRC]))`.
#
# The worker files are deliberately NOT in `JS_FILES`:
#   • They must not run on the main thread.
#   • Excluding them keeps the existing build gates (risk pre-stamping,
#     bare-IOC types, `_rawText` LF-normalisation, worker-spawn allow-list)
#     from iterating worker-only code that has no business obeying any of
#     those rules.
# Worker source itself is still subject to the AGENTS.md ban on
# `eval` / `new Function` / network — review at the file level, not via a
# build gate.
#
# These are defined here (before the Tier 5 block split below) so the
# `_block_srcs[0]` prepend sequence can reference them.
#
# See CONTRIBUTING.md → Worker subsystem.
def _worker_bundle(name: str) -> str:
    """Source of one worker bundle: its files (build/js_sources.py), in order."""
    return '\n'.join(read(f) for f in WORKER_BUNDLES[name])


def _esc_for_template(s: str) -> str:
    """Escape a string for a JS template literal (backticks, backslashes, ${)."""
    return s.replace('\\', '\\\\').replace('`', '\\`').replace('${', '\\${')

_yara_worker_bundle_src = _worker_bundle('yara')
yara_worker_js = (
    'const __YARA_WORKER_BUNDLE_SRC = `'
    + _esc_for_template(_yara_worker_bundle_src)
    + '`;\n'
)

# File-digest worker: `_md5Bytes` from hashes.js + the onmessage handler.
_hash_worker_bundle_src = _worker_bundle('hash')
hash_worker_js = (
    'const __HASH_WORKER_BUNDLE_SRC = `'
    + _esc_for_template(_hash_worker_bundle_src)
    + '`;\n'
)

# Timeline parse-only worker.
# Bundle order matters — the shim defines `RENDER_LIMITS`, `EVTX_COLUMN_ORDER`,
# `TIMELINE_MAX_ROWS`, the `IOC` proxy, and the `escalateRisk` / `pushIOC` /
# `lfNormalize` no-op stubs the renderer sources reach for at module load.
# `row-store.js` sits between the shim and the renderers so the worker-side
# `packRowChunk` / `RowStore` / `RowStoreBuilder` symbols are defined before
# `timeline.worker.js::_parseCsv` calls them; the SAME file is also in
# APP_JS_FILES (main bundle) so the host receives the chunks the worker
# packs and assembles them into a `RowStore` of its own.
# The renderers then concatenate in the same order the main bundle uses
# (csv → sqlite → evtx → pcap). The timeline.worker.js trailer carries the
# parse functions and the `self.onmessage` dispatcher. EvtxDetector and
# `PcapRenderer._analyzePcapInfo` are deliberately NOT invoked from the
# worker — analysis runs on the main thread (the analyser path uses
# `pushIOC` / `IOC.*` / `escalateRisk` globals that only the main bundle
# defines). The worker only calls `PcapRenderer._parsePcap` /
# `_parsePcapng` (pure parsers) plus `_streamPacketRows` / `_pktToRow`
# (pure formatters).
_timeline_worker_bundle_src = _worker_bundle('timeline')

# ── Dual-bundle invariant: row-store.js MUST be in BOTH bundles ─────────────
# `src/row-store.js` defines `RowStore` / `RowStoreBuilder` / `packRowChunk`,
# which are referenced by main-thread consumers (GridViewer, every grid
# renderer, the Timeline route) AND by the timeline parse-only worker
# (which packs rows into chunks via `packRowChunk` and posts them as
# transferable typed-array buffers). The two copies must stay in sync —
# they're literally the same source file concatenated into both bundles.
#
# These asserts make a future "let's split row-store into a worker-only
# fork" PR fail loudly at build time rather than silently producing a
# main bundle without the class (no Timeline) or a worker bundle without
# `packRowChunk` (no streaming). Cheap: the asserts run once per build,
# the strings have already been read into memory.
assert 'src/row-store.js' in APP_JS_FILES, (
    'BUILD INVARIANT: src/row-store.js must be present in APP_JS_FILES '
    '(main bundle). It is the sole producer of the RowStore class type '
    'every grid renderer hands to GridViewer; without it the main '
    'bundle has no row container and Timeline + every grid view fails '
    'to mount.'
)
_ROW_STORE_SRC_FOR_ASSERT = read('src/row-store.js')
assert _ROW_STORE_SRC_FOR_ASSERT in _timeline_worker_bundle_src, (
    'BUILD INVARIANT: src/row-store.js must be concatenated into '
    '_timeline_worker_bundle_src (timeline parse-only worker bundle). '
    'The worker calls packRowChunk to pack streamed CSV/EVTX/SQLite '
    'rows into transferable typed-array chunks; without the file in '
    'the worker bundle the worker throws ReferenceError on the first '
    "rows-chunk post and Timeline receives a zero-row store. See the "
    'comment block above this assertion for the dual-home rationale.'
)
del _ROW_STORE_SRC_FOR_ASSERT

timeline_worker_js = (
    'const __TIMELINE_WORKER_BUNDLE_SRC = `'
    + _esc_for_template(_timeline_worker_bundle_src)
    + '`;\n'
)

# EncodedContentDetector worker.
# Bundle order matters — the shim defines the IOC table, the
# `PARSER_LIMITS.MAX_UNCOMPRESSED` cap, and the `_trimPathExtGarbage` helper
# the detector reads at module load. pako is the Decompressor sync fallback
# (DecompressionStream isn't always present in WorkerGlobalScope on every
# browser); JSZip is used by the detector to validate embedded ZIP candidates
# and prune false-positive zlib hits. The encoded.worker.js trailer carries
# the `self.onmessage` dispatcher that drives `EncodedContentDetector.scan()`
# and eagerly fires `lazyDecode()` on every cheap finding.
# `_DETECTOR_FILES` (defined above) lists the class root + nine helper
# modules under `src/decoders/`; concatenating them in that order is
# equivalent to what `JS_FILES` does on the main thread.
_encoded_worker_bundle_src = _worker_bundle('encoded')

encoded_worker_js = (
    'const __ENCODED_WORKER_BUNDLE_SRC = `'
    + _esc_for_template(_encoded_worker_bundle_src)
    + '`;\n'
)

# IOC mass-extract worker.
# Bundle order matters — the shim defines the IOC table plus the host-side
# helpers (`looksLikeIpVersionString`, `stripDerTail`, `_trimPathExtGarbage`)
# that `src/ioc-extract.js` reads at module load. The shim AND the host
# `src/ioc-extract.js` are mirrored into the worker bundle: the host bundle
# already loads `src/ioc-extract.js` as a regular `JS_FILES` entry (so the
# `_extractInterestingStrings` shim can call into the same core
# synchronously), and the worker bundle re-includes it here. The
# `ioc-extract.worker.js` trailer carries the `self.onmessage` dispatcher.
#
# `scripts/check_shim_parity.py` diffs the shim's IOC table / helper bodies
# against `src/constants.js` so silent drift is caught at build time.
_ioc_extract_worker_bundle_src = _worker_bundle('ioc-extract')
ioc_extract_worker_js = (
    'const __IOC_EXTRACT_WORKER_BUNDLE_SRC = `'
    + _esc_for_template(_ioc_extract_worker_bundle_src)
    + '`;\n'
)


# ── Tier 5 — split the App bundle into FOUR inline `<script>` blocks ─────────

# Browsers can yield to layout / paint / event delivery **between**
# `<script>` tags. Splitting the App into four smaller blocks keeps total
# CPU the same but eliminates the single ≥50 ms compile task that drags
# TBT. Same load order as before — only the **emission shape** changes
# (one `<script>` per block instead of one mega-block).
#
# Boundary rules:
#   • Block 1 (primitives & shared helpers) — every entry up to but not
#     including the first docx renderer dep. Gets the worker-bundle
#     constants (`__YARA_WORKER_BUNDLE_SRC` / `__TIMELINE_WORKER_BUNDLE_SRC`
#     / `__ENCODED_WORKER_BUNDLE_SRC`), `LOUPE_VERSION`, and
#     `DEFAULT_YARA_RULES` prepended at the very top so `worker-manager.js`
#     and `app-core.js` find them at module-eval time.
#   • Block 2 (renderers + dispatch) — every renderer plus the docx
#     helper chain (`docx-parser.js`, `style-resolver.js`,
#     `numbering-resolver.js`, `content-renderer.js`,
#     `security-analyzer.js`), `renderer-registry.js`, `render-route.js`.
#   • Block 3 (App shell, part 1) — `app-core.js`, every
#     `src/app/timeline/*.js`, `app-load.js`, `app-sidebar.js`,
#     `app-sidebar-focus.js`.
#   • Block 4 (App shell, part 2 + kick-off) — `app-yara.js`,
#     `app-ui.js`, `app-settings.js`,
#     `app-breadcrumbs.js`. The trailing `new App().init();` lives at the
#     end of `app-breadcrumbs.js` — the LAST file in `APP_JS_FILES` and
#     therefore the LAST line of Block 4 — so every
#     `Object.assign(App.prototype, …)` mixin has landed its methods on
#     the prototype before `App.init()` runs.
#
# `Object.assign(App.prototype, …)` ordering invariants preserved by
# construction: every override sits **later** in `APP_JS_FILES` than the
# methods it overrides, and `APP_JS_FILES` is split here by **index range**
# (not re-ordered), so the across-block sequence is identical to today's
# single-block sequence. The block boundaries are aligned to natural
# subsystem seams so no Object.assign mixin straddles a boundary in a way
# that matters: `app-core.js` (defines `App` and `extendApp`) is the
# first entry of Block 3, ahead of every mixin.
#
# Build gates (`_check_risk_pre_stamping`, `_check_bare_ioc_types`,
# `_check_raw_text_normalisation`, `_check_worker_spawn_allowlist`)
# iterate `EARLY_JS_FILES + APP_JS_FILES` so coverage is preserved across
# the split — they read the source list, not the emitted blocks.
def _index_of(rel):
    """Locate a file in `APP_JS_FILES`. Fails the build if missing — keeps
    the boundary anchors honest if a future refactor removes / renames
    one of the boundary files."""
    try:
        return APP_JS_FILES.index(rel)
    except ValueError:
        raise SystemExit(
            f"Tier-5 block split: boundary anchor {rel!r} missing from "
            "APP_JS_FILES. Re-pick a boundary or update _index_of() callers."
        )

from build.js_sources import APP_BLOCK_ANCHORS  # noqa: E402
_BLOCK2_START = _index_of(APP_BLOCK_ANCHORS[0])
_BLOCK3_START = _index_of(APP_BLOCK_ANCHORS[1])
_BLOCK4_START = _index_of(APP_BLOCK_ANCHORS[2])

APP_BLOCKS = [
    APP_JS_FILES[:_BLOCK2_START],                # Block 1 — primitives
    APP_JS_FILES[_BLOCK2_START:_BLOCK3_START],   # Block 2 — renderers + dispatch
    APP_JS_FILES[_BLOCK3_START:_BLOCK4_START],   # Block 3 — App shell, part 1
    APP_JS_FILES[_BLOCK4_START:],                # Block 4 — App shell, part 2 + kick-off
]

# Sanity check — the four slices must cover every entry exactly once.
_covered = APP_BLOCKS[0] + APP_BLOCKS[1] + APP_BLOCKS[2] + APP_BLOCKS[3]
assert _covered == APP_JS_FILES, (
    "Tier-5 block split: APP_BLOCKS slices don't cover APP_JS_FILES exactly."
)

_ESBUILD_MODE = os.environ.get('LOUPE_ESBUILD', '')
_USE_ESBUILD_BLOCKS = _ESBUILD_MODE == '1'
_USE_ESBUILD_FULL = _ESBUILD_MODE == 'full'
_ESBUILD_MINIFY = os.environ.get('LOUPE_ESBUILD_MINIFY') == '1'


def _join_app_block(files):
    """Concatenate an APP_BLOCKS slice, or esbuild-bundle it when opted in."""
    if not _USE_ESBUILD_BLOCKS:
        return '\n'.join(read(f) for f in files)
    from pathlib import Path
    from build.bundle_esbuild import bundle_iife
    paths = [Path(BASE) / f for f in files]
    return bundle_iife(paths, minify=_ESBUILD_MINIFY)


def _join_app_full():
    """Concatenate all of APP_JS_FILES into one block (optionally minified)."""
    body = '\n'.join(read(f) for f in APP_JS_FILES)
    if not _ESBUILD_MINIFY:
        return body
    from build.bundle_esbuild import minify_concat_script
    return minify_concat_script(body)


if _USE_ESBUILD_BLOCKS:
    print('NOTE  LOUPE_ESBUILD=1 — per-block esbuild IIFE (legacy bisect path)')
elif _USE_ESBUILD_FULL:
    note = 'NOTE  LOUPE_ESBUILD=full — single-app concat block'
    if _ESBUILD_MINIFY:
        note += ' + esbuild minify (whitespace/syntax)'
    print(note)

if _USE_ESBUILD_FULL:
    _block_srcs = [_join_app_full()]
else:
    _block_srcs = [_join_app_block(g) for g in APP_BLOCKS]

# Stamp `LOUPE_VERSION`, the YARA-rules constant, and the three worker-
# bundle constants at the top of Block 1. Order matters at runtime:
# `worker-manager.js` (inside Block 1) reads the bundle constants at
# module-eval time, and `app-core.js` (inside Block 3) reads
# `LOUPE_VERSION` and `DEFAULT_YARA_RULES`.
_block_srcs[0] = (
    f"const LOUPE_VERSION = '{VERSION}';\n"
    + icons_js_const()
    + (f"const __LOUPE_TEST_API__ = true;\n" if TEST_API else '')
    + default_yara_js
    + geoip_bundle_js          # __GEOIP_BUNDLE_B64 — read by src/geoip/bundled-geoip.js
    + yara_worker_js
    + hash_worker_js
    + timeline_worker_js
    + encoded_worker_js
    + ioc_extract_worker_js
    + _block_srcs[0]
)

# The HTML tokenizer reads a script's text in states of its own: `<!--`
# enters "escaped", `-->` leaves it, and `<script` followed by a space, `/`
# or `>` while escaped enters "double escaped", where `</script>` no longer
# ends the element. A block that a `<!--` with no `-->` after it leaves
# escaped, and that then names `<script ` (a string, a regex), swallows the
# rest of the page into one script. Walk each block as the tokenizer does
# and refuse such a bundle; write `<!-` + `-` (or `<!-{2}` in a regex).
def _script_data_problem(src: str):
    low = src.lower()
    i, n, state = 0, len(low), 'data'
    ends = ' \t\n\f\r/>'
    while i < n:
        if state == 'data':
            j = low.find('<', i)
            if j < 0:
                return None
            if low.startswith('<!--', j):
                state, i = 'escaped', j + 4
                continue
            if low.startswith('</script', j) and j + 8 < n and low[j + 8] in ends:
                return (j, '</script> ends the block early')
            i = j + 1
        elif state == 'escaped':
            a, b = low.find('-->', i), low.find('<script', i)
            c = low.find('</script', i)
            nxt = min(x for x in (a, b, c, n) if x >= 0)
            if nxt == n:
                return None
            if nxt == a:
                state, i = 'data', a + 3
            elif nxt == c:
                if c + 8 < n and low[c + 8] in ends:
                    return (c, '</script> ends the block early')
                i = c + 8
            else:
                if b + 7 < n and low[b + 7] in ends:
                    state, i = 'double', b + 7
                else:
                    i = b + 7
        else:
            c = low.find('</script', i)
            if c < 0:
                return (i, 'a <!-- without --> then <script leaves the block "double escaped": its </script> would not end it')
            if c + 8 < n and low[c + 8] in ends:
                state, i = 'escaped', c + 8
            else:
                i = c + 8
    return None


for _bi, _bsrc in enumerate(_block_srcs):
    _prob = _script_data_problem(_bsrc)
    if _prob:
        _at, _why = _prob
        raise SystemExit(
            'build: app script block ' + str(_bi + 1) + ': ' + _why + ' (near: '
            + repr(_bsrc[max(0, _at - 80):_at + 40]) + ')'
        )

# Emit one `<script>` tag per block. The `\n` padding around each block's
# content keeps the rendered HTML legible without affecting JS semantics.
app_blocks_html = '\n'.join(f'  <script>\n{src}\n  </script>' for src in _block_srcs)

# Source-tree gates run via build.pipeline / make.py (scripts/build/gates/).

# ── Node build ───────────────────────────────────────────────────────────────
# `--node` writes dist/loupe-mcp.js from the same sources and stops: the
# page is not written. scripts/build/node_bundle.py has the layout.
if NODE_BUILD:
    from build.node_bundle import node_bundle_source  # noqa: E402
    _vendor_text = {
        'vendor/jszip.min.js': jszip, 'vendor/xlsx.full.min.js': xlsx_js,
        'vendor/pdf.min.js': pdf_js, 'vendor/pdf.worker.min.js': pdf_wrk_js,
        'vendor/highlight.min.js': highlight_js, 'vendor/utif.min.js': utif_js,
        'vendor/exifr.min.js': exifr_js, 'vendor/tldts.min.js': tldts_js,
        'vendor/pako.min.js': pako_js, 'vendor/lzma-d-min.js': lzma_js,
        'vendor/jsqr.min.js': jsqr_js,
    }
    _node_src = node_bundle_source(
        read=read, version=VERSION, default_yara_js=default_yara_js,
        geoip_js=geoip_bundle_js, vendor_src=lambda rel: _vendor_text[rel],
    )
    # LOUPE_NODE_OUT: write elsewhere (the reproducibility test builds twice).
    _node_out = os.environ.get('LOUPE_NODE_OUT') or os.path.join(BASE, 'dist', 'loupe-mcp.js')
    os.makedirs(os.path.dirname(os.path.abspath(_node_out)), exist_ok=True)
    with open(_node_out, 'w', encoding='utf-8', newline='\n') as _f:
        _f.write(_node_src)
    print(f"OK  Built {_node_out}  ({os.path.getsize(_node_out):,} bytes)")
    from build.gates.node_contract import check_node_contract  # noqa: E402
    _node_violations = check_node_contract(_node_out)
    if _node_violations:
        raise SystemExit('Build gate failed — dist/loupe-mcp.js reaches for a forbidden capability.\n  '
                         + '\n  '.join(_node_violations))
    raise SystemExit(0)

# File extensions accepted by the open-file input. Keep as a list for sanity.
ACCEPT_EXTS = [
    '.docx','.docm','.xlsx','.xlsm','.xls','.ods','.pptx','.pptm','.ppt','.odt','.odp',
    '.csv','.tsv','.doc','.msg','.eml','.lnk','.hta','.rtf','.pdf',
    '.zip','.gz','.gzip','.tar','.tgz','.rar','.7z','.cab','.iso','.img','.one',
    '.dmg','.pkg','.mpkg',
    '.url','.webloc','.website','.iqy','.slk','.wsf','.wsc','.wsh','.reg','.inf','.sct','.msi',
    '.html','.htm','.mht','.mhtml','.xhtml','.xml','.vbs','.vbe','.js','.jse','.ps1','.bat','.cmd',
    '.ics','.vcf','.txt','.log','.json','.ndjson','.jsonl','.ini','.cfg','.yml','.yaml',
    '.jpg','.jpeg','.png','.gif','.bmp','.webp','.ico','.tif','.tiff','.avif','.svg',
    '.evtx','.sqlite','.db','.exe','.dll','.sys','.scr','.cpl','.ocx','.drv','.com','.xll',
    '.elf','.so','.o','.dylib','.bundle',
    '.pem','.der','.crt','.cer','.p12','.pfx','.key',
    '.pgp','.gpg','.asc','.sig',
    '.jar','.war','.ear','.class',
    '.applescript','.jxa','.scpt','.scptd','.plist',
    '.application','.manifest',
    '.msix','.msixbundle','.appx','.appxbundle','.appinstaller',
    '.crx','.xpi',
]
accept_attr = ','.join(ACCEPT_EXTS)

HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:; frame-src blob:; worker-src blob:; form-action 'none'; base-uri 'none'; object-src 'none';">
  <meta name="description" content="Loupe — a 100% offline, single-file security analyser for suspicious files. No server, no uploads, no tracking.">
  <title>Loupe</title>
  <link rel="icon" type="image/svg+xml" href="{favicon_data_uri()}">
  <style>{css}</style>
  <!-- Apply the saved theme before first paint. -->
  <script>
    (function () {{
      try {{
        var THEME_IDS = ['light','dark','midnight','solarized','mocha','latte'];
        var DARK_THEMES = {{ dark:1, midnight:1, solarized:1, mocha:1 }};
        var saved = null;
        try {{ saved = localStorage.getItem('loupe_theme'); }} catch (_) {{}}
        var id;
        if (saved && THEME_IDS.indexOf(saved) !== -1) {{
          id = saved;
        }} else {{
          var prefersLight = false;
          try {{
            prefersLight = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
          }} catch (_) {{}}
          id = prefersLight ? 'light' : 'dark';
        }}
        var b = document.body || document.documentElement;
        // <body> doesn't exist yet — stash on <html> and re-apply once body lands
        var applyTo = function (el) {{
          for (var i = el.classList.length - 1; i >= 0; i--) {{
            var cls = el.classList[i];
            if (cls.indexOf('theme-') === 0) el.classList.remove(cls);
          }}
          el.classList.add('theme-' + id);
          el.classList.toggle('dark', !!DARK_THEMES[id]);
        }};
        // Once <body> exists we need the classes there, not on <html>.
        // If this script runs before </head> we schedule a one-shot
        // observer that copies the classes across the moment <body> is parsed.
        if (document.body) {{
          applyTo(document.body);
        }} else {{
          applyTo(document.documentElement);
          var mo = new MutationObserver(function () {{
            if (document.body) {{
              applyTo(document.body);
              document.documentElement.classList.remove('dark');
              for (var i = document.documentElement.classList.length - 1; i >= 0; i--) {{
                var cls = document.documentElement.classList[i];
                if (cls.indexOf('theme-') === 0) document.documentElement.classList.remove(cls);
              }}
              mo.disconnect();
            }}
          }});
          mo.observe(document.documentElement, {{ childList: true }});
        }}
      }} catch (_) {{ /* never let theme bootstrap break the page */ }}
    }})();
  </script>
</head>
<body>


  <!-- ── Toolbar ─────────────────────────────────────────────────────── -->
  <div id="toolbar">
    <span id="app-title">{logo('tb', 30)}<span class="logo-word">Loupe</span></span>
    <div class="tb-separator"></div>
    <!-- File operations group -->
    <div class="tb-group" id="file-ops">
      <div class="tb-menu-wrap">
        <button class="tb-btn" id="btn-open" aria-haspopup="menu" aria-expanded="false" title="Open a file or folder (or drag &amp; drop)">{icon('folder')}<span>Open</span>{icon('chevron-down', 'tb-caret')}</button>
        <div class="tb-menu hidden" id="open-menu" role="menu"></div>
      </div>
      <button class="tb-btn tb-icon-btn hidden" id="btn-close" title="Close file" aria-label="Close file">{icon('x')}</button>
      <nav class="hidden" id="breadcrumbs" aria-label="File path"></nav>
      <div class="tb-menu-wrap hidden" id="ws-switcher">
        <button type="button" class="tb-btn" id="btn-ws" aria-haspopup="menu" aria-expanded="false" title="Workspace">
          {icon('layers')}<span>Workspace</span>{icon('chevron-down', 'tb-caret')}
        </button>
        <div class="ws-menu hidden" id="ws-menu" role="menu" aria-label="Workspace"></div>
      </div>
    </div>
    <button class="tb-btn tb-icon-btn" id="btn-security" title="Toggle security sidebar (S)" aria-label="Security sidebar">{icon('shield')}</button>
    <button class="tb-btn tb-icon-btn" id="btn-yara" title="YARA rule editor (Y)" aria-label="YARA rules">{icon('scan')}</button>
    <button class="tb-btn tb-icon-btn" id="btn-settings" title="Settings (,) · Help (?)" aria-label="Settings">{icon('sliders')}</button>
    <!-- File picker. accept is a hint; All Files still works. -->
    <input type="file" id="file-input" accept="{accept_attr}" multiple style="display:none">
    <!-- Folder picker. Drag-and-drop of a folder is unreliable in some browsers, so this is the dependable path. -->
    <input type="file" id="folder-input" webkitdirectory multiple style="display:none">

  </div>

  <!-- ── Main area (viewer + sidebar side-by-side) ──────────────────── -->
  <div id="main-area">

    <!-- viewer -->
    <div id="viewer">
      <div id="viewer-toolbar" class="hidden">
        <div class="vt-group">
          <button class="tb-btn tb-accent-btn" id="btn-copy-analysis" title="Copy a summary to the clipboard (Ctrl+Enter)">{icon('sparkles')}<span>Summarize</span></button>
          <div class="tb-menu-wrap">
            <button class="tb-btn" id="btn-export" aria-haspopup="menu" aria-expanded="false" title="Export analysis in various formats">{icon('share')}<span>Export</span>{icon('chevron-down', 'tb-caret')}</button>
            <div class="tb-menu hidden" id="export-menu" role="menu"></div>
          </div>
          <button class="tb-btn" id="btn-scratchpad" title="Work on this file's text by hand in a scratchpad">{icon('scratchpad')}<span>Scratchpad</span></button>
        </div>
        <div class="vt-search">
          {icon('search', 'vt-search-icon')}
          <input type="text" id="doc-search" placeholder="Search content…" spellcheck="false">
          <button class="vt-search-nav" id="doc-search-prev" title="Previous match (Shift+Enter)" aria-label="Previous match">{icon('chevron-up')}</button>
          <button class="vt-search-nav" id="doc-search-next" title="Next match (Enter)" aria-label="Next match">{icon('chevron-down')}</button>
          <span id="doc-search-count"></span>
        </div>
        <div class="vt-spacer"></div>
        <div class="vt-zoom">
          <button class="tb-btn vt-zoom-btn" id="btn-zoom-out" title="Zoom out" aria-label="Zoom out">{icon('minus')}</button>
          <span id="zoom-level">100%</span>
          <button class="tb-btn vt-zoom-btn" id="btn-zoom-in" title="Zoom in" aria-label="Zoom in">{icon('plus')}</button>
        </div>
      </div>
      <div id="drop-zone">
        <div class="dz-mark">{logo('dz', 88)}</div>
        <div class="dz-text">Drop a file to inspect it</div>
        <div class="dz-sub">Email, Office, PDF, archives, scripts, binaries, logs, and more. Nothing leaves this page.</div>
        <div class="dz-actions">
          <span class="dz-btn dz-btn-primary">{icon('upload')}<span>Choose a file</span></span>
        </div>
        <div class="dz-hints">
          <span><kbd>Ctrl</kbd> <kbd>V</kbd> to paste</span>
          <span>{icon('lock')} Works offline</span>
          <span><kbd>?</kbd> for shortcuts</span>
        </div>
      </div>
      <div id="page-container"></div>
    </div>

    <!-- sidebar resize handle -->
    <div id="sidebar-resize" class="hidden"></div>

    <!-- sidebar -->
    <div id="sidebar" class="hidden">
      <div id="sb-risk" class="sb-risk risk-low">
        <span id="sb-risk-title">No threats detected</span>
      </div>
      <div id="sb-body"></div>
    </div>

    <!-- Timeline. -->
    <div id="timeline-root"></div>

    <!-- Scratchpad (src/app/app-scratchpad.js). -->
    <div id="scratch-root"></div>

  </div><!-- /#main-area -->

  <!-- Loading overlay. The decode phrase pool shows while a selection decode is running. -->
  <div id="loading" class="hidden">
    <div class="loading-content">
      <span class="spinner"></span>
      <div class="loading-msg">
        <span class="lm" style="--i:0">Bonking it with a stick</span>

        <span class="lm" style="--i:1">Dusting for fingerprints</span>
        <span class="lm" style="--i:2">Connecting the dots</span>
        <span class="lm" style="--i:3">Putting it under the microscope</span>
        <span class="lm" style="--i:4">Running it through the centrifuge</span>
        <span class="lm" style="--i:5">Calibrating the instruments</span>
        <span class="lm" style="--i:6">Giving it a firm talking-to</span>
        <span class="lm" style="--i:7">Asking it nicely to explain itself</span>
        <span class="lm" style="--i:8">Staring at it until it blinks</span>
        <span class="lm" style="--i:9">Reading its diary</span>
        <span class="lm" style="--i:10">Asking it about its feelings</span>
        <span class="lm" style="--i:11">Casting a revealing spell</span>
        <span class="lm" style="--i:12">Whispering to the bytes</span>
        <span class="lm" style="--i:13">Waving the wand</span>
        <span class="lm" style="--i:14">Letting it simmer</span>
        <span class="lm" style="--i:15">Marinating the sample</span>
        <span class="lm" style="--i:16">Slow-roasting the results</span>
        <span class="lm" style="--i:17">Letting it breathe</span>
        <span class="lm" style="--i:18">Warming up the engines</span>
        <span class="lm" style="--i:19">Smoothing the edges</span>
        <span class="lm" style="--i:20">Piecing it together</span>
        <span class="lm" style="--i:21">Nearly there</span>
        <span class="lm" style="--i:22">Hang tight</span>
        <span class="lm" style="--i:23">On the case</span>
        <span class="lm" style="--i:24">Prodding it with a longer stick</span>
        <span class="lm" style="--i:25">Tapping it to see if it's hollow</span>
        <span class="lm" style="--i:26">Flipping it over to check underneath</span>
        <span class="lm" style="--i:27">Knocking to see if anyone's home</span>
        <span class="lm" style="--i:28">Squeezing it gently</span>
        <span class="lm" style="--i:29">Pinching it to see if it's real</span>
        <span class="lm" style="--i:30">Rattling the container</span>
        <span class="lm" style="--i:31">Pressing all the buttons</span>
        <span class="lm" style="--i:32">Following the money</span>
        <span class="lm" style="--i:33">Bringing it in for questioning</span>
        <span class="lm" style="--i:34">Building a psychological profile</span>
        <span class="lm" style="--i:35">Taking careful measurements</span>
        <span class="lm" style="--i:36">Weighing it on the scale</span>
        <span class="lm" style="--i:37">Checking under the cushions</span>
        <span class="lm" style="--i:38">Interrogating the metadata</span>
        <span class="lm" style="--i:39">Consulting the magic 8-ball</span>
        <span class="lm" style="--i:40">Shaking it like a snow globe</span>
        <span class="lm" style="--i:41">Holding it up to the light</span>
        <span class="lm" style="--i:42">Sniffing for anomalies</span>
        <span class="lm" style="--i:43">Polishing the magnifying glass</span>
        <span class="lm" style="--i:44">Unfolding the treasure map</span>
        <span class="lm" style="--i:45">Asking the rubber duck</span>
        <span class="lm" style="--i:46">Lifting the carpet</span>
        <span class="lm" style="--i:47">Peeling back the layers</span>
        <span class="lm" style="--i:48">Tuning the antenna</span>
        <span class="lm" style="--i:49">Deciphering the runes</span>
        <span class="lm" style="--i:50">Counting the breadcrumbs</span>
        <span class="lm" style="--i:51">Putting on the detective hat</span>
        <span class="lm" style="--i:52">Adjusting the monocle</span>
        <span class="lm" style="--i:53">Leafing through the evidence</span>
        <span class="lm" style="--i:54">Shining the UV light</span>
        <span class="lm" style="--i:55">Pulling the thread</span>
        <span class="lm" style="--i:56">Turning over every stone</span>
        <span class="lm" style="--i:57">Recalibrating the flux capacitor</span>

        <!-- Decode phrases. Hidden unless a selection decode is running. -->
        <span class="lm-decode" style="--i:0">Throwing every key at the lock</span>
        <span class="lm-decode" style="--i:1">Bruteforcing the XOR key</span>
        <span class="lm-decode" style="--i:2">Trying ROT-1 through ROT-25</span>
        <span class="lm-decode" style="--i:3">Walking the column cribs</span>
        <span class="lm-decode" style="--i:4">Peeling Base64 off Base64</span>
        <span class="lm-decode" style="--i:5">Reversing reversed reverses</span>
        <span class="lm-decode" style="--i:6">Sniffing for hidden separators</span>
        <span class="lm-decode" style="--i:7">Stripping interleaved nulls</span>
        <span class="lm-decode" style="--i:8">Unwrapping safe-link wrappers</span>
        <span class="lm-decode" style="--i:9">Rebuilding the char-array</span>
        <span class="lm-decode" style="--i:10">Inflating zlib payloads</span>
        <span class="lm-decode" style="--i:11">Dechunking the hex escapes</span>
        <span class="lm-decode" style="--i:12">Concatenating the fragments</span>
        <span class="lm-decode" style="--i:13">Defanging the IOCs</span>
        <span class="lm-decode" style="--i:14">Cycling Caesar shifts</span>
        <span class="lm-decode" style="--i:15">Splitting on every delimiter</span>
        <span class="lm-decode" style="--i:16">Comparing key-length 2, 3, 4</span>
        <span class="lm-decode" style="--i:17">Scoring against the dictionary</span>
        <span class="lm-decode" style="--i:18">Looking for the magic word</span>
        <span class="lm-decode" style="--i:19">Asking the cipher to confess</span>
        <span class="lm-decode" style="--i:20">Recursing one layer deeper</span>
        <span class="lm-decode" style="--i:21">Chaining decode pipelines</span>
        <span class="lm-decode" style="--i:22">Pulling at every loose thread</span>
        <span class="lm-decode" style="--i:23">Hunting for plaintext</span>
        <span class="lm-decode" style="--i:24">Reading between the bytes</span>
        <span class="lm-decode" style="--i:25">Spotting the powershell</span>
        <span class="lm-decode" style="--i:26">Catching the IEX in the act</span>
        <span class="lm-decode" style="--i:27">Holding it under UV</span>
        <span class="lm-decode" style="--i:28">Comparing every shift</span>
        <span class="lm-decode" style="--i:29">Trying the obvious passwords</span>
        <span class="lm-decode" style="--i:30">Brute-forcing politely</span>
        <span class="lm-decode" style="--i:31">Decoding all the way down</span>
      </div>
      <!-- Progress line, for example a row count while a timeline is parsing. -->
      <div id="loading-subtitle" class="loading-subtitle"></div>
    </div>
  </div>


  <!-- ── Toast ───────────────────────────────────────────────────────── -->
  <div id="toast" class="hidden"></div>

  <!-- ── Noscript ────────────────────────────────────────────────────── -->
  <noscript>
    <div class="noscript-msg">
      <h2>🕵🏻 Loupe requires JavaScript</h2>
      <p>This is a client-side security analysis tool — all processing happens locally in your browser. Please enable JavaScript to continue.</p>
    </div>
  </noscript>

  <!-- Drop and paste capture. Runs before the rest of the app so an early drop is not lost. -->
  <script>
{early_drop_js}
  </script>

  <!-- Application. Split into several script blocks so the page can paint between them. -->
{app_blocks_html}


  <!-- Libraries. SheetJS, pdf.js, and highlight.js are compiled on first use. -->

  <!-- JSZip. -->
  <script>
{jszip}
  </script>

  <!-- SheetJS, pdf.js, and highlight.js. Not run until a file needs them. -->
  <script type="text/plain" id="loupe-lazy-xlsx">
{xlsx_js}
  </script>
  <script type="text/plain" id="loupe-lazy-pdf-worker">
{pdf_wrk_js}
  </script>
  <script type="text/plain" id="loupe-lazy-pdf">
{pdf_js}
  </script>
  <script type="text/plain" id="loupe-lazy-hljs">
{highlight_js}
  </script>

  <!-- UTIF — TIFF images. -->
  <script>
{utif_js}
  </script>

  <!-- exifr — image metadata. -->
  <script>
{exifr_js}
  </script>

  <!-- tldts — domain extraction. -->
  <script>
{tldts_js}
  </script>

  <!-- pako — zlib / gzip. -->
  <script>
{pako_js}
  </script>

  <!-- LZMA — 7-Zip headers. -->
  <script>
{lzma_js}
  </script>

  <!-- jsQR — QR codes in images, PDFs, and email. -->
  <script>
{jsqr_js}
  </script>
</body>
</html>"""

# Output path:
#   • release build → docs/index.html (served by GitHub Pages, signed at release)
#   • --test-api    → docs/index.test.html (NEVER deployed, NEVER signed)
docs = os.path.join(BASE, 'docs')
os.makedirs(docs, exist_ok=True)
out_filename = 'index.test.html' if TEST_API else 'index.html'
out = os.path.join(docs, out_filename)
with open(out, 'w', encoding='utf-8') as _f:
    _f.write(HTML)

size = os.path.getsize(out)
print(f"OK  Built {out}  ({size:,} bytes / {size//1024} KB)"
      + ('  [test-api]' if TEST_API else ''))


# ── Build gate: test-API markers must NEVER appear in release bundles ─────────
# Defence-in-depth against the test-API leaking into a shipped release. The
# `--test-api` flag is the only path that ever embeds these markers, and the
# CI release path never passes that flag — but if a future contributor edits
# the orchestrator wrong, this gate catches the leak before it reaches Pages
# / Sigstore signing.
#
# We re-read the just-written release bundle and assert neither
# `__LOUPE_TEST_API__` nor `__loupeTest` (the public surface name) appears
# in it. Both strings are unique enough that a false positive in vendored
# code or YARA rules is not a concern (we sanity-check that assumption on
# every build by greping rules + vendor for the same tokens — the gate
# prints a clear error if anyone introduces such a substring).
from build.gates.fuzz_path_leak import check_fuzz_path_leak  # noqa: E402
from build.gates.release_test_api import check_release_test_api  # noqa: E402


def _fail_bundle_gate(header: str, violations: list[str]) -> None:
    if violations:
        raise SystemExit(header + '\n  ' + '\n  '.join(violations))


if not TEST_API:
    _fail_bundle_gate(
        'Build gate failed — test-API marker(s) leaked into release bundle.',
        check_release_test_api(out),
    )

_fail_bundle_gate(
    'Build gate failed — fuzz harness path(s) leaked into bundle.',
    check_fuzz_path_leak(out),
)
