'use strict';
// ════════════════════════════════════════════════════════════════════════════
// ui-backdrop.js — drifting node network behind the landing page.
//
// One fixed <canvas> under every surface (z-index -1). Nodes drift slowly
// and link to neighbours with lines that fade with distance, tinted by
// the theme's --accent-rgb. The loop runs only while the landing page is
// visible: it stops while a file is open, the tab is hidden, the theme is
// Midnight, or the OS asks for reduced motion. Capped at ~30 fps.
// ════════════════════════════════════════════════════════════════════════════

function startBackdrop() {
  const cv = document.createElement('canvas');
  cv.id = 'bg-canvas';
  cv.setAttribute('aria-hidden', 'true');
  document.body.prepend(cv);
  const ctx = cv.getContext('2d');
  const dz = document.getElementById('drop-zone');
  const motion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const LINK = 130;
  let nodes = [], rgb = '124 140 255', w = 0, h = 0, raf = 0, last = 0;

  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = innerWidth; h = innerHeight;
    cv.width = w * dpr; cv.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const n = Math.max(24, Math.min(80, Math.round(w * h / 16000)));
    nodes = Array.from({ length: n }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25,
    }));
  };

  const frame = (t) => {
    raf = requestAnimationFrame(frame);
    if (t - last < 33) return;
    last = t;
    ctx.clearRect(0, 0, w, h);
    for (const p of nodes) {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > w) p.vx = -p.vx;
      if (p.y < 0 || p.y > h) p.vy = -p.vy;
    }
    ctx.lineWidth = 1;
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j], d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d > LINK) continue;
        ctx.strokeStyle = `rgb(${rgb} / ${(1 - d / LINK) * .28})`;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
    }
    ctx.fillStyle = `rgb(${rgb} / .55)`;
    for (const p of nodes) { ctx.beginPath(); ctx.arc(p.x, p.y, 1.4, 0, 6.283); ctx.fill(); }
  };

  // Start or stop to match what is on screen; re-read the theme tint.
  const sync = () => {
    const on = !document.hidden && !(motion && motion.matches)
      && !document.body.classList.contains('theme-midnight')
      && !(dz && dz.classList.contains('has-document'));
    rgb = getComputedStyle(document.body).getPropertyValue('--accent-rgb').trim() || rgb;
    cv.style.display = on ? '' : 'none';
    if (on && !raf) { if (!nodes.length) resize(); raf = requestAnimationFrame(frame); }
    if (!on && raf) { cancelAnimationFrame(raf); raf = 0; }
  };

  const mo = new MutationObserver(sync);
  mo.observe(document.body, { attributes: true, attributeFilter: ['class'] });
  if (dz) mo.observe(dz, { attributes: true, attributeFilter: ['class'] });
  document.addEventListener('visibilitychange', sync);
  if (motion && motion.addEventListener) motion.addEventListener('change', sync);
  addEventListener('resize', () => { if (nodes.length) resize(); });
  sync();
}

// Cosmetic: start once the page is idle so it never delays drop handling.
if (typeof window !== 'undefined' && typeof document !== 'undefined' && document.body) {
  (window.requestIdleCallback || ((f) => setTimeout(f, 50)))(() => {
    try { startBackdrop(); } catch (_) { /* cosmetic only */ } // loupe-allow:silent-catch
  });
}
