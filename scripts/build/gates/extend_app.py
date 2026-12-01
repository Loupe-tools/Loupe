"""Mixin gate: methods are added to App and TimelineView through
extendApp() / extendTimelineView(), which throw on a name that is
already defined. A bare Object.assign would let the later definition
silently replace the earlier one."""
from __future__ import annotations

import re

from build.gate_sources import gate_js_files, is_comment_line, read_js, iter_js_under_root

_APP_PROTOTYPE_ASSIGN_RE = re.compile(
    r"Object\.assign\s*\(\s*(?:App\.prototype|TimelineView(?:\.prototype)?)\s*,")
# The two files that define the helpers.
_ALLOWLIST = frozenset({'src/app/app-core.js', 'src/app/timeline/timeline-view.js'})


def check_extend_app(root: str | None = None) -> list[str]:
    violations: list[str] = []
    if root:
        for rel, txt in iter_js_under_root(root):
            if rel in _ALLOWLIST:
                continue
            for lineno, line in enumerate(txt.splitlines(), start=1):
                if is_comment_line(line):
                    continue
                if _APP_PROTOTYPE_ASSIGN_RE.search(line):
                    violations.append(f'{rel}:{lineno}: {line.strip()}')
        return violations
    for rel in gate_js_files():
        if rel in _ALLOWLIST:
            continue
        text = read_js(rel)
        for lineno, line in enumerate(text.splitlines(), start=1):
            if is_comment_line(line):
                continue
            if _APP_PROTOTYPE_ASSIGN_RE.search(line):
                violations.append(f'{rel}:{lineno}: {line.strip()}')
    return violations