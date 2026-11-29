'use strict';
// ════════════════════════════════════════════════════════════════════════════
// icons.js — UI icons and the Loupe logo.
//
// Icon bodies live in src/icons.json. scripts/build.py inlines them into the
// static HTML shell and defines `LOUPE_ICONS` (name → inner SVG markup) at
// the top of the first script block, so runtime-built buttons use the same
// set. `.icon` in core.css sets size, fill, and stroke.
// ════════════════════════════════════════════════════════════════════════════

function loupeIconSvg(name, extraClass) {
  const body = (typeof LOUPE_ICONS !== 'undefined' && LOUPE_ICONS[name]) || '';
  const cls = 'icon icon-' + name + (extraClass ? ' ' + extraClass : '');
  return '<svg class="' + cls + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + body + '</svg>';
}

// Returns a fresh <svg> element. The markup is a build-time constant, never
// user input, so the template parse is safe.
function loupeIcon(name, extraClass) {
  const tpl = document.createElement('template');
  tpl.innerHTML = loupeIconSvg(name, extraClass);
  return tpl.content.firstChild;
}

// Menu rows take either an icon name or a short text glyph.
function fillIconSlot(el, iconOrText) {
  if (typeof LOUPE_ICONS !== 'undefined' && LOUPE_ICONS[iconOrText]) el.appendChild(loupeIcon(iconOrText));
  else el.textContent = iconOrText || '';
}
