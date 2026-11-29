"""Icons and logo for the HTML shell.

Icon bodies come from src/icons.json (single source). The build inlines
them into static markup via `icon()` and exposes the same map to the app
as `LOUPE_ICONS` (see `icons_js_const()`), which src/icons.js reads.
"""
from __future__ import annotations

import json
import os
from urllib.parse import quote

_BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

with open(os.path.join(_BASE, 'src', 'icons.json'), 'r', encoding='utf-8') as _f:
    ICONS = {k: v for k, v in json.load(_f).items() if not k.startswith('_')}


def icon(name: str, extra_class: str = '') -> str:
    if name not in ICONS:
        raise SystemExit(f'build: unknown icon {name!r} (add it to src/icons.json)')
    cls = f'icon icon-{name}' + (f' {extra_class}' if extra_class else '')
    return (f'<svg class="{cls}" viewBox="0 0 24 24" aria-hidden="true" '
            f'focusable="false">{ICONS[name]}</svg>')


def icons_js_const() -> str:
    # sort_keys keeps the bundle byte-for-byte reproducible.
    return 'const LOUPE_ICONS = ' + json.dumps(ICONS, sort_keys=True, ensure_ascii=False) + ';\n'


def _logo_body(gid: str) -> str:
    """App-icon tile: white loupe on a blue-to-cyan gradient."""
    return (
        f'<defs><linearGradient id="{gid}" x1="2" y1="2" x2="30" y2="30" '
        f'gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#6d7cff"/>'
        f'<stop offset="1" stop-color="#1fb8e0"/></linearGradient>'
        f'<linearGradient id="{gid}s" x1="0" y1="1" x2="0" y2="16" '
        f'gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fff" stop-opacity=".22"/>'
        f'<stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient></defs>'
        f'<rect x="1" y="1" width="30" height="30" rx="8.5" fill="url(#{gid})"/>'
        f'<rect x="1" y="1" width="30" height="15" rx="8.5" fill="url(#{gid}s)"/>'
        f'<circle cx="14" cy="14" r="6.4" fill="#fff" fill-opacity=".14" stroke="#fff" stroke-width="2.6"/>'
        f'<path d="M18.9 18.9l4.6 4.6" stroke="#fff" stroke-width="3.2" stroke-linecap="round"/>'
        f'<path d="M11.2 13.2a3 3 0 0 1 2.1-2.2" fill="none" stroke="#fff" stroke-opacity=".8" '
        f'stroke-width="1.5" stroke-linecap="round"/>'
    )


def logo(uid: str, size: int = 26) -> str:
    """Inline logo mark. `uid` keeps gradient ids unique per instance."""
    return (f'<svg class="logo-mark" viewBox="0 0 32 32" width="{size}" height="{size}" '
            f'aria-hidden="true" focusable="false">{_logo_body("lg-" + uid)}</svg>')


def favicon_data_uri() -> str:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
           f'{_logo_body("f")}</svg>')
    return 'data:image/svg+xml,' + quote(svg, safe='/:=" .,-')


def logo_file_svg() -> str:
    """Standalone logo for the README (screenshots/logo.svg)."""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="64" height="64">'
            f'{_logo_body("lg")}</svg>\n')


if __name__ == '__main__':
    # python3 scripts/build/ui_assets.py > screenshots/logo.svg
    import sys
    sys.stdout.write(logo_file_svg())
