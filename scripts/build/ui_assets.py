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
    """The Loupe detective: fedora, trench coat, and a magnifying glass.
    Drawn from simple shapes so it reads at favicon size and looks the
    same on every OS (unlike the 🕵🏻 emoji it is based on)."""
    return (
        f'<defs><linearGradient id="{gid}" x1="19" y1="13" x2="30" y2="24" '
        f'gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#6d7cff"/>'
        f'<stop offset="1" stop-color="#1fb8e0"/></linearGradient></defs>'
        # coat, shirt, tie, lapels
        f'<path d="M2.5 32c.5-5 4.3-8.2 11.5-8.2S25 27 25.5 32z" fill="#c69a5e"/>'
        f'<path d="M9.6 24.4 14 30.5l4.4-6.1c-1.3-.4-2.7-.6-4.4-.6s-3.1.2-4.4.6z" fill="#f4efe6"/>'
        f'<path d="M14 25l-1 1.5 1 4 1-4z" fill="#3a3f4b"/>'
        f'<path d="M9.6 24.4 7.7 25.8l3.4 4.6 2.9.1zM18.4 24.4l1.9 1.4-3.4 4.6-2.9.1z" fill="#a87d45"/>'
        # neck, head, face
        f'<rect x="12.1" y="20" width="3.8" height="5" rx="1.3" fill="#e2b089"/>'
        f'<circle cx="14" cy="16.2" r="6.2" fill="#f3cba9"/>'
        f'<circle cx="11.8" cy="16.6" r=".85" fill="#2b2b33"/>'
        f'<circle cx="16.2" cy="16.6" r=".85" fill="#2b2b33"/>'
        f'<path d="M12.6 19.4c.9.6 1.9.6 2.8 0" stroke="#b9805e" stroke-width=".8" '
        f'fill="none" stroke-linecap="round"/>'
        # fedora
        f'<ellipse cx="14" cy="12.1" rx="10.2" ry="2.6" fill="#4a3426"/>'
        f'<path d="M7.9 12c-.2-4.3 1.6-8.6 6.1-8.6s6.3 4.3 6.1 8.6c-1.8.6-3.8.8-6.1.8'
        f's-4.3-.2-6.1-.8z" fill="#5f4331"/>'
        f'<path d="M14 3.5c-.7 1.1-1 2.3-1 3.5" stroke="#46301f" stroke-width="1" '
        f'fill="none" stroke-linecap="round"/>'
        f'<path d="M8 10.1c1.8.6 3.8.8 6 .8s4.2-.2 6-.8v1.8c-1.8.6-3.8.8-6 .8s-4.2-.2-6-.8z" '
        f'fill="#2b1e16"/>'
        # magnifying glass in hand
        f'<path d="M20.8 22.6l-2.6 3.4" stroke="#3a3f4b" stroke-width="2.6" stroke-linecap="round"/>'
        f'<circle cx="17.9" cy="26.4" r="2.3" fill="#f3cba9"/>'
        f'<circle cx="24.4" cy="18.6" r="5.1" fill="#e6f5ff" fill-opacity=".9" '
        f'stroke="url(#{gid})" stroke-width="2.2"/>'
        f'<path d="M21.9 17.6a2.8 2.8 0 0 1 2.2-2.1" stroke="#fff" stroke-width="1.2" '
        f'stroke-linecap="round" fill="none"/>'
    )


def logo(uid: str, size: int = 26) -> str:
    """Inline logo mark. `uid` keeps gradient ids unique per instance."""
    return (f'<svg class="logo-mark" viewBox="0 0 32 32" width="{size}" height="{size}" '
            f'aria-hidden="true" focusable="false">{_logo_body("lg-" + uid)}</svg>')


def favicon_data_uri() -> str:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
           f'{_logo_body("f")}</svg>')
    # The URI sits inside href="…": swap to single quotes, encode the rest.
    return 'data:image/svg+xml,' + quote(svg.replace('"', "'"), safe="/:=' .,-")


def logo_file_svg() -> str:
    """Standalone logo for the README (screenshots/logo.svg)."""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="64" height="64">'
            f'{_logo_body("lg")}</svg>\n')


if __name__ == '__main__':
    # python3 scripts/build/ui_assets.py > screenshots/logo.svg
    import sys
    sys.stdout.write(logo_file_svg())
