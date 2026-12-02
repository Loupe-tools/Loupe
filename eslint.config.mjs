// ESLint 9 flat config for Loupe.
//
// Loupe is a single-HTML-file app built by concatenating every file in
// src/ into one inline <script>. Because the architecture intentionally
// relies on cross-file globals (`App` extended across five app-*.js
// files, every renderer class referenced by name from
// renderer-registry.js, ten vendored libraries exposed as globals),
// this config is deliberately *minimal*: we run ESLint as a foot-gun
// catcher, not a style enforcer.
//
// What this config is for:
//   - Parse errors (free)
//   - No eval / no new Function (the single most important invariant
//     in the threat model — see SECURITY.md)
//   - Classic bug shapes: unreachable code, duplicate keys, const
//     reassignment, assignment-in-condition, dead function assigns,
//     broken typeof comparisons.
//
//   - Undefined names (`no-undef`). Every file is a global scope in one
//     concatenated script, so the set of known globals is computed here:
//     every top-level declaration in src/, plus the browser / worker
//     built-ins the code uses, the vendored libraries and the constants
//     build.py stamps in. A misspelt class or helper name is an error
//     instead of a ReferenceError on the one code path that reaches it.
//
// What this config is NOT for:
//   - `no-implicit-globals` — the whole app is intentionally implicit
//     globals inside one concatenated script tag.
//   - Style rules (indent, quotes, semi, …). Out of scope.
//
// Run it through `python3 scripts/lint_js.py`: one pass over all of src/
// with the global set above, then one pass per worker bundle, where the
// globals are only what that bundle's own files declare. A helper that
// exists in the main bundle but not in a worker is caught there.
//
// If a rule starts flagging real code in CI, prefer narrowing the
// rule's scope or adding a per-line `// eslint-disable-next-line`
// over broadening this config.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.join(ROOT, 'src');

// Top-level declarations across src/ (column 0: `class X`, `function X`,
// `const X` …) and explicit exports from an IIFE (`window.X = …`, or
// `global.X = …` where the IIFE's parameter is the global object).
function declaredIn(names, file) {
  const src = fs.readFileSync(file, 'utf8');
  for (const m of src.matchAll(/^(?:async\s+)?(?:class|function\*?|const|let|var)\s+([A-Za-z_$][\w$]*)/gm)) names[m[1]] = 'readonly';
  for (const m of src.matchAll(/^\s*(?:window|self|globalThis|global)\.([A-Za-z_$][\w$]*)\s*=/gm)) names[m[1]] = 'readonly';
}

// src/node/ is the Node build's own code (dist/loupe-mcp.js); the page
// never sees its names, so they are only known to src/node/ itself.
const NODE_DIR = path.join(SRC, 'node');

function sourceGlobals(withNode) {
  const names = {};
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (withNode || p !== NODE_DIR) walk(p); }
      else if (e.name.endsWith('.js')) declaredIn(names, p);
    }
  };
  walk(SRC);
  return names;
}

const readonly = (names) => Object.fromEntries(names.map(n => [n, 'readonly']));

// Browser and worker built-ins the code uses. Add a name here only when
// the platform really provides it.
const PLATFORM = readonly([
  'window', 'self', 'document', 'navigator', 'location', 'console', 'performance', 'crypto',
  'localStorage', 'indexedDB', 'innerWidth', 'innerHeight', 'addEventListener',
  'setTimeout', 'clearTimeout', 'requestAnimationFrame', 'cancelAnimationFrame',
  'requestIdleCallback', 'cancelIdleCallback', 'getComputedStyle', 'confirm',
  'atob', 'btoa', 'TextDecoder', 'TextEncoder', 'URL', 'URLSearchParams',
  'Blob', 'File', 'FileReader', 'Image', 'Worker', 'MessageChannel',
  'DOMParser', 'DOMException', 'Node', 'NodeFilter', 'CSS',
  'Event', 'CustomEvent', 'AbortController',
  'ResizeObserver', 'MutationObserver', 'DecompressionStream',
]);

// Vendored libraries (vendor/, see VENDORED.md).
const VENDORED = readonly([
  'JSZip', 'pako', 'XLSX', 'pdfjsLib', 'hljs', 'tldts', 'UTIF', 'jsQR', 'exifr', 'LZMA',
]);

// Constants scripts/build.py prepends to the bundle.
const BUILD_STAMPED = readonly([
  'LOUPE_VERSION', 'LOUPE_ICONS', 'DEFAULT_YARA_RULES', '__GEOIP_BUNDLE_B64',
  '__YARA_WORKER_BUNDLE_SRC', '__HASH_WORKER_BUNDLE_SRC', '__TIMELINE_WORKER_BUNDLE_SRC',
  '__ENCODED_WORKER_BUNDLE_SRC', '__IOC_EXTRACT_WORKER_BUNDLE_SRC',
]);

// Node names behind `typeof module !== 'undefined'` / `typeof Buffer`
// guards: a few pure modules are also loaded by the unit tests.
const NODE_GUARDED = readonly(['module', 'Buffer']);

// ── Worker bundles ──────────────────────────────────────────────────────────
// `scripts/lint_js.py` runs this config once per worker bundle with
// LOUPE_LINT_WORKER_BUNDLE = { name, files, vendor, unchecked }. A worker
// sees only its own files, so the globals are what those files declare
// plus what a WorkerGlobalScope provides.
const WORKER_PLATFORM = readonly([
  'self', 'console', 'performance', 'crypto', 'setTimeout', 'clearTimeout',
  'atob', 'btoa', 'TextDecoder', 'TextEncoder', 'URL', 'URLSearchParams',
  'Blob', 'File', 'DecompressionStream', 'AbortController', 'DOMException', 'MessageChannel',
]);
const VENDOR_GLOBAL = { 'vendor/pako.min.js': 'pako', 'vendor/jszip.min.js': 'JSZip' };

function workerGlobals(spec) {
  const names = {};
  for (const f of spec.files) declaredIn(names, path.join(ROOT, f));
  const vendored = (spec.vendor || []).map(f => VENDOR_GLOBAL[f]).filter(Boolean);
  return { ...WORKER_PLATFORM, ...NODE_GUARDED, ...readonly(vendored), ...readonly(spec.unchecked || []), ...names };
}

const WORKER_SPEC = process.env.LOUPE_LINT_WORKER_BUNDLE
  ? JSON.parse(process.env.LOUPE_LINT_WORKER_BUNDLE) : null;
const GLOBALS = WORKER_SPEC
  ? workerGlobals(WORKER_SPEC)
  : { ...PLATFORM, ...VENDORED, ...BUILD_STAMPED, ...NODE_GUARDED, ...sourceGlobals(false) };

// ── The Node build (src/node/, scripts/build/node_bundle.py) ───────────────
// The files that run with the page's code (the DOM, the realm and
// analyse.js in the analysis thread; views.js with the report readers) see
// `require`, `process` and `Buffer` hidden: they get the page's names plus
// the two Node globals they use. The server side (the rest of src/node/) is
// ordinary Node code.
const NODE_REALM_FILES = ['src/node/html-entities.js', 'src/node/dom.js', 'src/node/png.js', 'src/node/realm.js', 'src/node/analyse.js', 'src/node/views.js'];
const NODE_BUILD = readonly(['structuredClone', 'setImmediate', '__LOUPE_NODE_WORKERS', '__loupeAnalysisRealm', '__loupeReportRealm']);
const NODE_HOST = readonly(['require', 'process', 'module', '__filename', 'Buffer', 'setInterval', 'clearInterval']);
const NODE_REALM_GLOBALS = { ...PLATFORM, ...VENDORED, ...BUILD_STAMPED, ...NODE_GUARDED, ...sourceGlobals(true), ...NODE_BUILD };
const NODE_HOST_GLOBALS = { ...NODE_REALM_GLOBALS, ...NODE_HOST };

const RULES = {
  // ── Security invariants (hard errors) ────────────────────────
  'no-eval': 'error',
  'no-implied-eval': 'error',
  'no-new-func': 'error',
  'no-script-url': 'error',

  // ── Classic bug shapes (hard errors) ─────────────────────────
  'no-const-assign': 'error',
  'no-dupe-args': 'error',
  'no-dupe-class-members': 'error',
  'no-dupe-keys': 'error',
  'no-duplicate-case': 'error',
  'no-func-assign': 'error',
  'no-import-assign': 'error',
  'no-obj-calls': 'error',
  'no-unreachable': 'error',
  'no-unsafe-finally': 'error',
  'no-unsafe-negation': 'error',
  'use-isnan': 'error',
  'valid-typeof': 'error',
  'getter-return': 'error',
  'no-self-assign': 'error',
  'no-compare-neg-zero': 'error',

  // ── Suspicious patterns (warn — don't fail CI) ───────────────
  'no-cond-assign': ['warn', 'except-parens'],
  'no-sparse-arrays': 'warn',
  'no-unused-vars': ['warn', {
    vars: 'local',         // a top-level name is another file's import
    args: 'none',          // unused fn args are common in renderer sigs
    varsIgnorePattern: '^_',
    caughtErrors: 'none',  // `catch (e)` with unused e is idiomatic here
  }],
  'no-empty': ['warn', { allowEmptyCatch: true }],
  'no-constant-condition': ['warn', { checkLoops: false }],
  'no-ex-assign': 'warn',

  // ── Undefined names (see the globals above) ──────────────────
  'no-undef': 'error',

  // ── Explicitly OFF (architectural, see file header) ──────────
  'no-redeclare': 'off',
};

const LANG = (globals) => ({ ecmaVersion: 2022, sourceType: 'script', globals });
const LINTER = { reportUnusedDisableDirectives: 'warn' };

export default [
  {
    files: ['src/**/*.js'],
    ignores: ['src/node/**'],
    languageOptions: LANG(GLOBALS),
    linterOptions: LINTER,
    rules: RULES,
  },
  {
    files: NODE_REALM_FILES,
    languageOptions: LANG(NODE_REALM_GLOBALS),
    linterOptions: LINTER,
    rules: RULES,
  },
  {
    files: ['src/node/**/*.js'],
    ignores: NODE_REALM_FILES,
    languageOptions: LANG(NODE_HOST_GLOBALS),
    linterOptions: LINTER,
    rules: RULES,
  },
];
