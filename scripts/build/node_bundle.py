"""Assemble dist/loupe-mcp.js: the Node build (MCP server + command line).

One CommonJS file, no dependencies, built from the same `src/` as the page.
`scripts/build.py --node` calls `node_bundle_source(...)` with the pieces it
already has (comment-stripped sources, the YARA rules, the worker bundles,
the vendored libraries) so both artefacts come from one build.

Layout of the output, top to bottom:

    #!/usr/bin/env node + notice
    const LOUPE_VERSION
    const __LOUPE_NODE_WORKERS = { yara(self, …) { <bundle> }, … }
        each worker bundle as a function the analysis thread calls to
        start that "worker" (src/node/realm.js); a parameter list shadows
        `window` / `document` / the CommonJS names, as a worker has none.
    function __loupeAnalysisRealm(…) { … return LoupeNodeAnalysis; }
        runs only in the analysis thread: src/node prelude (DOM, realm),
        the page's constants, then APP_JS_FILES (minus NODE_EXCLUDE) in
        the page's blocks and order, then the vendored libraries, then
        src/node/analyse.js.
    function __loupeReportRealm(…) { … }
        the pure report readers for the server thread (NODE_REPORT_FILES).
    src/node host files (NODE_HOST_FILES), last src/node/main.js.

Strictness follows the page. The page runs its bundle as four <script>
blocks; a block whose first statement is 'use strict' is strict (today the
renderers' block), the others are sloppy. Here a sloppy block is inlined in
the realm function (whose body starts with a plain statement, so it is not
strict) and a strict block runs in a nested function that starts with that
directive and hands its top-level names back to the realm.

Deterministic: inputs are read in list order, nothing depends on time or
the machine except LOUPE_VERSION (same rule as the page).
"""
from __future__ import annotations

import re

from build.js_sources import (
    APP_BLOCK_ANCHORS, APP_JS_FILES, NODE_ANALYSIS_FILES, NODE_EXCLUDE,
    NODE_HOST_FILES, NODE_PRELUDE_FILES, NODE_REPORT_FILES, NODE_VENDORS,
    WORKER_BUNDLES,
)

# Names a vendored library or worker bundle must not see: a browser has
# none of them, and some libraries change course when they find them
# (pdf.js turns to its Node paths on `process`, JSZip to Buffers).
_HIDDEN = ['module', 'exports', 'define', 'require', 'global', 'process', 'Buffer', '__filename', '__dirname']
_WORKER_PARAMS = ['self', 'window', 'document', 'globalThis'] + _HIDDEN

_TOP_DECL = re.compile(r'^(?:async\s+)?(?:class|function\*?|const|let|var)\s+([A-Za-z_$][\w$]*)', re.M)
_STRICT_HEAD = re.compile(r"^\s*(['\"])use strict\1")


def _blocks(files: list[str]) -> list[list[str]]:
    idx = [APP_JS_FILES.index(a) for a in APP_BLOCK_ANCHORS]
    cuts = [0] + idx + [len(APP_JS_FILES)]
    out = []
    for a, b in zip(cuts, cuts[1:]):
        out.append([f for f in APP_JS_FILES[a:b] if f in files])
    return out


def _top_names(src: str) -> list[str]:
    seen: list[str] = []
    for m in _TOP_DECL.finditer(src):
        if m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def node_bundle_source(*, read, version: str, default_yara_js: str, geoip_js: str,
                       vendor_src) -> str:
    """Return the text of dist/loupe-mcp.js.

    read(rel)        -> comment-stripped source of a src/ file (build.py's `read`)
    vendor_src(rel)  -> a vendored library's source, as the page ships it
    """
    parts: list[str] = []
    parts.append('#!/usr/bin/env node\n')
    parts.append(
        '// Loupe ' + version + ' — MCP server and command-line analyser.\n'
        '// Built from the Loupe sources by `python3 scripts/build.py --node`; do not edit.\n'
        '// Loupe is MPL-2.0; bundled libraries keep their own licences (VENDORED.md).\n'
        '// Offline: no network, no child processes. Run `node loupe-mcp.js --help`.\n'
    )
    parts.append(f"const LOUPE_VERSION = '{version}';\n")

    # Worker bundles, one function each.
    parts.append('const __LOUPE_NODE_WORKERS = {\n')
    for name in sorted(WORKER_BUNDLES):
        body = '\n'.join(read(f) for f in WORKER_BUNDLES[name])
        parts.append(f'  {name!r}: function ({", ".join(_WORKER_PARAMS)}) {{\n')
        parts.append(body)
        parts.append('\n  },\n')
    parts.append('};\n')

    # The analysis realm.
    parts.append('function __loupeAnalysisRealm(__workers, __threads, ' + ', '.join(_HIDDEN) + ') {\n')
    # A plain first statement: the realm body is not strict, like the
    # page's first block.
    parts.append('void 0;\n')
    for f in NODE_PRELUDE_FILES:
        parts.append(read(f) + '\n')
    parts.append('NodeRealm.install(__workers, __threads);\n')
    parts.append(default_yara_js)
    parts.append(geoip_js)
    for name in sorted(WORKER_BUNDLES):
        const = '__' + name.upper().replace('-', '_') + '_WORKER_BUNDLE_SRC'
        parts.append(f"const {const} = '/*loupe-worker:{name}*/';\n")

    files = [f for f in APP_JS_FILES if f not in NODE_EXCLUDE]
    for i, block in enumerate(_blocks(files)):
        if not block:
            continue
        src = '\n'.join(read(f) for f in block)
        if i > 0 and _STRICT_HEAD.match(src):
            names = _top_names(src)
            parts.append('var ' + ', '.join(names) + ';\n')
            parts.append('({ ' + ', '.join(names) + ' } = (function () {\n' + src + '\n')
            parts.append('return { ' + ', '.join(names) + ' };\n})());\n')
        else:
            parts.append(src + '\n')

    for rel, exported in NODE_VENDORS:
        parts.append('(function (' + ', '.join(_HIDDEN) + ') {\n')
        parts.append(vendor_src(rel))
        parts.append('\n;')
        for n in exported:
            parts.append(f"if (typeof {n} !== 'undefined') globalThis.{n} = {n};")
        parts.append('\n}).call(globalThis);\n')

    for f in NODE_ANALYSIS_FILES:
        parts.append(read(f) + '\n')
    parts.append('return LoupeNodeAnalysis;\n}\n')

    # The report readers for the server thread.
    parts.append('function __loupeReportRealm(window, document, ' + ', '.join(_HIDDEN) + ') {\n')
    parts.append('void 0;\n')
    for f in NODE_REPORT_FILES:
        parts.append(read(f) + '\n')
    parts.append('return { LoupeReport, LoupeReportMarkdown, LoupeReportSchema, LoupeViews, PARSER_LIMITS, RENDER_LIMITS, IOC };\n}\n')

    # Everything after this marker is the server's own code; the
    # node-contract gate (scripts/build/gates/node_contract.py) holds it to
    # its allow-list.
    parts.append('/* @loupe-node:host */\n')
    parts.append("(function () {\n'use strict';\n")
    for f in NODE_HOST_FILES:
        parts.append(read(f) + '\n')
    parts.append('})();\n')
    return ''.join(parts)
