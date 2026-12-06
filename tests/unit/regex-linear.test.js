'use strict';
// regex-linear.test.js — every regular expression in src/ takes
// (near-)linear time, and a bounded amount of V8's backtracking stack, on
// long runs of what it accepts.
//
// A JavaScript regex cannot be interrupted once it runs: a finder budget,
// a worker deadline or a render watchdog only acts between two regex
// calls. A pattern that backtracks on a long run (`\s*\(?\s*` after `exec`,
// `\s+$` on a line of blanks, `<[^>]*>` on a file of `<`) turns a
// megabyte of white space into minutes of one call. This test finds them
// by attacking each pattern with inputs derived from it
// (tests/helpers/regex-attack.js): for every quantifier, long runs of what
// it accepts, after the shortest text that leads the pattern to it, with
// and without a character that makes the match fail at the end, and the
// whole thing again and again. It measures how the time grows (time at n
// against time at n/2), not milliseconds, so a slow machine does not fail
// it.
//
// What is attacked (tests/helpers/regex-inventory.js):
//   • every regex literal in src/**/*.js, and every `new RegExp` of
//     constant strings;
//   • every other `new RegExp(...)` site, listed in DYNAMIC below: the
//     decoders' are captured while the decoder pass scans hostile text
//     (their sources are built from limits and tables at run time), the
//     others are given as the regexes they build, or say why they are
//     not attacked (the analyst's own search, a script's pattern that
//     ScriptEval screens);
//   • the regex strings of the bundled YARA rules (src/rules/*.yar), as
//     YaraEngine compiles them: the rules are trusted, the text is not.
//
// A regex the attack flags either gets fixed or goes in EXEMPT with the
// reason it may stay: the text it sees is short or bounded (then `maxLen`
// says how long, and the test checks it is fast at that length) or is
// not the file's (rule source, a number, a label from Loupe's own
// tables). Keep EXEMPT short. CONTRIBUTING.md § Regular expressions on
// file text.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const INV = require('../helpers/regex-inventory.js');
const ATK = require('../helpers/regex-attack.js');
const H = require('../helpers/hostile-runs.js');
const { loadModules, loadModulesWithManifest } = require('../helpers/load-bundle.js');

const REPO = INV.REPO;

// ── Regexes that may stay as they are ─────────────────────────────────────
// [file, regex source, maxLen?] under the reason they are exempt. `maxLen`:
// the text the regex can see is at most this long (the test attacks it at
// that length and wants it under 50 ms).
const EXEMPT = [
  {
    why: "YARA rule source (the bundled rules, or rules the analyst writes or loads), not file text",
    regexes: [
      ['src/app/app-yara.js', String.raw`\/\*!\s*@loupe-category:\s*([^*]+?)\s*\*\/`],
      ['src/app/app-yara.js', String.raw`\brule\s+\w+\s*(?::\s*[\w\s]{1,128}?)?\s*\{[\s\S]{0,65536}?\n\}`],
      ['src/yara-engine.js', String.raw`"(?:[^"\\]|\\.)*"|=\s*\/(?:[^/\\\n]|\\.)*\/[gismxuy]*|\/\*[\s\S]*?\*\/|\/\/[^\n]*`],
      ['src/yara-engine.js', String.raw`\brule\s+(\w+)\s*(?::\s*([\w\s]{1,128}?))?\s*\{([\s\S]{0,65536}?)\n\}`],
      ['src/yara-engine.js', String.raw`(?:\$\w+|\w+)\s*=\s*"`],
      ['src/yara-engine.js', String.raw`(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"`],
      ['src/yara-engine.js', String.raw`(\$\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"\s*((?:nocase|wide|ascii|fullword|\s)*)|(\{[\s\S]*?\})\s*((?:nocase|wide|ascii|\s)*)|\/((?:[^/\\]|\\.)*)\/\s*([is]*)\s*((?:nocase|wide|ascii|\s)*))`],
    ],
  },
  {
    why: "Loupe's own text: a number's digits, a label or name from its own tables, a name the analyst gives",
    regexes: [
      ['src/app/app-settings.js', String.raw`^-+|-+$`],
      ['src/app/app-sidebar.js', String.raw`^-+|-+$`],
      ['src/app/app-yara.js', String.raw`^-+|-+$`],
      ['src/app/timeline/timeline-router.js', String.raw`syslog.*3164`],
      ['src/app/timeline/timeline-router.js', String.raw`syslog.*5424`],
      ['src/archive-budget.js', String.raw`\B(?=(\d{3})+(?!\d))`],
      ['src/node/tools.js', String.raw`\B(?=(\d{3})+(?!\d))`],
      ['src/report-markdown.js', String.raw`\B(?=(\d{3})+(?!\d))`],
      ['src/renderers/elf-renderer.js', String.raw`injection|another.*process|process_vm`],
      ['src/renderers/elf-renderer.js', String.raw`rootkit|kernel.*module`],
      ['src/renderers/elf-renderer.js', String.raw`fileless|memfd|memory.*map|executable.*mem`],
      ['src/renderers/elf-renderer.js', String.raw`deletion|forensic|self.*delet`],
      ['src/renderers/macho-renderer.js', String.raw`deletion|forensic|self.*delet`],
      ['src/renderers/elf-renderer.js', String.raw`IPC|shared.*mem|message.*queue`],
      ['src/renderers/macho-renderer.js', String.raw`injection|another.*process|task_for_pid|mach_vm`],
      ['src/renderers/macho-renderer.js', String.raw`fileless|memory.*load|NSCreateObject`],
      ['src/renderers/macho-renderer.js', String.raw`screen.*capture|window.*capture|surveillance|keylog|event.*tap`],
      ['src/renderers/macho-renderer.js', String.raw`persistence|login.*item|launch`],
      ['src/renderers/macho-renderer.js', String.raw`iokit|hardware|vm.*detect|fingerprint`],
      ['src/renderers/macho-renderer.js', String.raw`system.*info|sysctl`],
      ['src/renderers/pe-renderer.js', String.raw`injection|hollowing|remote.*thread|write.*process|apc|hijack|unmap`],
      ['src/renderers/pe-renderer.js', String.raw`dynamic|load.*library|getproc`],
    ],
  },
  {
    why: "the analyst's own text: a nicelist entry they typed, the pattern they wrote in the Regex tab",
    regexes: [
      ['src/app/timeline/timeline-view-popovers.js', String.raw`\[[^\]]*\]`],
      ['src/nicelist-user.js', String.raw`^["'` + '`' + String.raw`\[(]+|["'` + '`' + String.raw`\])]+$`],
    ],
  },
  {
    why: "the text it sees is bounded (maxLen): a head of the file (RendererRegistry's 4 KiB, 500 characters), a value of the PowerShell mini-evaluator (_psResolveExpression and its accessors take at most 400 characters), a 128-character preamble, a /Filespec body (2 KiB), a 400-character probe line, a 375-byte decoded payload, an OLE stream name, a script of at most 1 MiB (the JScript evaluator's cap) whose stack use is bounded by it",
    regexes: [
      ['src/decoders/base64-hex.js', String.raw`(?:^|[\r\n])\s*set\s+([_A-Za-z][A-Za-z0-9_]{0,63})\s+to\s+$`, 128],
      ['src/decoders/jscript-obfuscation.js', String.raw`fromCharCode|\.reverse\s*\(|\.replace\s*\(|\.split\s*\(|\beval\b|\bFunction\s*\(|unescape|atob|decodeURI|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|ActiveXObject|WScript|setTimeout\s*\(\s*['"\w]|document\.write|charCodeAt|['"]\s*\+\s*['"]|\[\s*['"][^'"]*['"]\s*(?:,\s*['"][^'"]*['"]\s*){4,}\]`, 1048576],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([A-Za-z_][\w]*|"[^"]+"|'[^']+')\s*=\s*(.+)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([\s\S]+?)\s+-join\s+(.+)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([\s\S]+?)\s+-split\s+(.+)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([\s\S]+?)\s*\.\.\s*([\s\S]+)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\[\s*(?:System\.)?[Cc]har\s*\]\s*\(\s*([\s\S]+?)\s*\)\s*$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\[\s*(?:System\.)?[Cc]har\s*\[\s*\]\s*\]\s*\(\s*([\s\S]+?)\s*\)\s*$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\[\s*(?:System\.)?[Ss]tring\s*\]\s*::\s*Join\s*\(\s*([\s\S]+?)\s*\)\s*$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\[\s*([^\]]+?)\s*\](.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\.\s*Substring\s*\(\s*([\s\S]+?)\s*\)(.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\.\s*Replace\s*\(\s*([\s\S]+?)\s*\)(.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\.\s*Insert\s*\(\s*([\s\S]+?)\s*\)(.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\.\s*Remove\s*\(\s*([\s\S]+?)\s*\)(.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^\.\s*([A-Za-z_][\w]*)(.*)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([\s\S]+?)\s+-(band|bor|bxor)\s+([\s\S]+)$`, 400],
      ['src/decoders/ps-mini-evaluator.js', String.raw`^([\s\S]+?)\s+-(eq|ne|gt|lt|ge|le)\s+([\s\S]+)$`, 400],
      ['src/renderer-registry.js', String.raw`<component\b(?![^>]*\bxmlns\s*=)`, 500],
      ['src/renderer-registry.js', String.raw`\bset\s+\w(?:[\w ]*\w)?\s+to\s+`, 4096],
      ['src/renderer-registry.js', String.raw`\bfunction\s+[\w$]+\s*\([^)]*\)\s*\{|\b(?:const|let)\s+[\w$]+\s*=`, 4096],
      ['src/renderer-registry.js', String.raw`^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s`, 4096],
      ['src/renderer-registry.js', String.raw`<#[\s\S]*?#>`, 4096],
      ['src/renderer-registry.js', String.raw`\b(?:if|while|for)\s+\[\[?[^\n]+\]\]?\s*;\s*then\b`, 4096],
      ['src/renderer-registry.js', String.raw`\$\([^)]+\)|` + '`' + String.raw`[^` + '`' + String.raw`]+` + '`' + String.raw``, 4096],
      ['src/renderer-registry.js', String.raw`\bDim\s+\w+(?:\s*,\s*\w+)*\s*$`, 4096],
      ['src/renderer-registry.js', String.raw`\bimport\s+[^\n;\s](?:[^\n;]*?[^\n;\s])?\s+from\s+['"]`, 4096],
      ['src/renderer-registry.js', String.raw`\b(?:const|let)\s+\w+\s*=\s*(?:\([^)]*\)|\w+)\s*=>`, 4096],
      ['src/renderer-registry.js', String.raw`\bfunction\s*\(\s*(?:[\w$]+\s*)?(?:,\s*[\w$]+\s*)*\)\s*\{`, 4096],
      ['src/renderer-registry.js', String.raw`^[^\S\r\n\u2028\u2029]*@\w[\w.]*(?:\s*\([^)]*\))?\s*$`, 4096],
      ['src/renderer-registry.js', String.raw`^[^\S\r\n\u2028\u2029]*class\s+\w+\s*(?:\([^)]*\))?\s*:`, 4096],
      ['src/renderers/pdf-renderer.js', String.raw`\/UF\s*\(((?:\\[\s\S]|[^\\)])*)\)`, 2048],
      ['src/renderers/pdf-renderer.js', String.raw`\/F\s*\(((?:\\[\s\S]|[^\\)])*)\)`, 2048],
      ['src/renderers/pdf-renderer.js', String.raw`\/Desc\s*\(((?:\\[\s\S]|[^\\)])*)\)`, 2048],
      ['src/renderers/ppt-renderer.js', String.raw`powerpoint|current.*user`, 64],
      ['src/renderers/svg-renderer.js', String.raw`<script|javascript:|on\w+\s*=`, 400],
      ['src/renderer-registry.js', String.raw`^[^\S\r\n\u2028\u2029]*def\s+\w[\w?!=]*[\s\S]{0,400}?^(?<=\S[^\S\r\n\u2028\u2029]*[\r\n\u2028\u2029])\s*end\s*$`, 4096],
      ['src/scratch-recipe.js', String.raw`^[\s[({@]*\d{2,3}(?:[\s,;]+\d{2,3}){3,}[\s\])};]*$`, 4096],
      ['src/text-shape.js', String.raw`^\s*(?:(?:var|let|const|function|class|import|export|return|if|else|for|while|switch|case|try|catch|async|await|module\.exports|require\s*\(|'use strict'|"use strict")\b|[}\])]|\/[/*]|\*\/?|\(\s*(?:function\b|\(\s*\)\s*=>|async\b)|!function\b|(?:[\w$]+|"[^"]*"|'[^']*')\s*:\s*.+,\s*(?:\/\/.*)?$)|[{;]\s*$|=>\s*[{(]?\s*$`, 400],
    ],
  },
  {
    why: "it runs from an opener to its closer, and the call site searches only the text up to the last closer (or a span that has one): every opener it tries reaches a closer, and the matches are the same",
    regexes: [
      ['src/decoders/applescript-obfuscation.js', String.raw`\brepeat\s+with\s+([_A-Za-z][A-Za-z0-9_]{0,63})\s+in\s+([_A-Za-z][A-Za-z0-9_]{0,63})\b([\s\S]{1,32768}?)^(?<=\S[^\S\r\n\u2028\u2029]*[\r\n\u2028\u2029])\s*end\s+repeat\b`],
      ['src/decoders/applescript-obfuscation.js', String.raw`\bstring\s+id\s*\{([^}]{1,32768})\}`],
      ['src/renderers/osascript-renderer.js', String.raw`\bstring\s+id\s*\{([^}]{1,32768})\}`],
      ['src/decoders/encoding-finders.js', String.raw`\/\*[\s\S]*?\*\/`],
      ['src/decoders/js-assembly.js', String.raw`\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^\]]{0,131072})\]\s*;?`],
      ['src/email-spoof.js', String.raw`<[^>]*>`],
      ['src/email-spoof.js', String.raw`\([^)]*\)`],
      ['src/renderer-helpers.js', String.raw`^<script[^>]*language\s*=\s*["']?([^"'\s>]+)["']?[^>]*>$`],
      ['src/renderers/doc-renderer.js', String.raw`\x13[^\x15]*\x15`],
      ['src/renderers/eml-renderer.js', String.raw`<img[^>]+>`],
      ['src/renderers/eml-renderer.js', String.raw`url\s*\([^)]*\)`],
      ['src/renderers/msg-renderer.js', String.raw`url\s*\([^)]*\)`],
      ['src/renderers/html-renderer.js', String.raw`<title[^>]*>([\s\S]*?)<\/title\b[^>]*>`],
      ['src/renderers/library-ms-renderer.js', String.raw`<(url|simpleLocation)[^>]*>([\s\S]*?)<\/\1>`],
      ['src/renderers/library-ms-renderer.js', String.raw`<url[^>]*>([\s\S]*?)<\/url>`],
      ['src/renderers/pdf-renderer.js', String.raw`\(([\s\S]{1,65536}?)\)`],
      ['src/renderers/pdf-renderer.js', String.raw`<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>`],
      ['src/renderers/pdf-renderer.js', String.raw`<rdf:li[^>]*>([\s\S]*?)<\/rdf:title>`],
      ['src/renderers/rtf-renderer.js', String.raw`\{\\[*]?\\template\s[^\}]+\}`],
      ['src/renderers/rtf-renderer.js', String.raw`\{\\(title|subject|author|operator|creatim|revtim)\s+([^}]*)\}`],
      ['src/renderers/svg-renderer.js', String.raw`<!DOCTYPE[^[>]*\[[^\]]*\]>`],
      ['src/renderers/svg-renderer.js', String.raw`<!DOCTYPE[^>]*>`],
      ['src/renderers/svg-renderer.js', String.raw`<script[\s>][\s\S]*?<\/script\b[^>]*>`],
      ['src/renderers/svg-renderer.js', String.raw`<!ENTITY\s[^>]*>`],
      ['src/renderers/svg-renderer.js', String.raw`<!DOCTYPE[^<>]+SYSTEM\s[^>]*>`],
    ],
  },
  {
    why: "a window of bounded length after each start (`{0,4096}`, `{20,4096}?`, `{0,400}`): linear, but up to the window's length in steps a character on text made of starts; the bound is the rule's or finder's own reach",
    regexes: [
      ['src/decoders/applescript-obfuscation.js', String.raw`\bdo\s+shell\s+script\s+(.{1,4096}?)(?:(?<!\s)\s+(?=with\s+administrator\s+privileges\b|password\b|as\s+\w+|without\b|returning\b)|(?=[\r\n])|$)`],
      ['src/renderers/osascript-renderer.js', String.raw`\bdo\s+shell\s+script\s+(.{1,4096}?)(?:(?<!\s)\s+(?=with\s+administrator\s+privileges\b|password\b|as\s+\w+|without\b|returning\b)|(?=[\r\n])|$)`],
      ['src/decoders/js-assembly.js', String.raw`eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)\s*\{[\s\S]{0,4096}?\}\s*\(\s*(['"])((?:(?!\1)[^\\]|\\.){2,1048576}?)\1\s*,\s*(\d{1,3})\s*,\s*(\d{1,5})\s*,\s*(['"])((?:(?!\5)[^\\\r\n]|\\.){0,524288})\5\s*\.\s*split\s*\(\s*(['"])\|\7\s*\)`],
      ['src/decoders/php-obfuscation.js', String.raw`\$([A-Za-z_]\w{0,63})\s*=\s*([^;\r\n]{0,400}?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[[^\]\r\n]{0,80}\][^;\r\n]{0,120})\s*;`],
      ['src/renderers/xlsx-renderer.js', String.raw`(?:_xl(?:fn|ws)\.)?[A-Z][A-Z0-9_.]{0,255}(?=\s*\()`],
      ['src/scratch-ops.js', String.raw`[A-Za-z_$][\w$.]{0,255}\$?\s*\(`],
      ['src/renderers/pdf-renderer.js', String.raw`\b(?:launchURL|getURL|response)\s*\(\s*\{?[^);]{0,400}?ADBE\s*\.`],
      ['src/decoders/python-obfuscation.js', String.raw`\(\s*lambda\b[^:\r\n]{0,80}:[\s\S]{0,500}?\b(exec|eval|compile)\s*\(([^)]{0,400})\)`],
      ['src/rules/document-threats.yar', String.raw`\/Launch\b[^>]{0,400}\((?:[^)\\]|\\.){0,200}(\.(exe|com|bat|cmd|scr|pif|ps1|vbs|vbe|jse?|wsf|hta|lnk|msi|cpl|jar)\b|\b(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)\b)`],
      ['src/rules/document-threats.yar', String.raw`\((?:[^)\\]|\\.){0,200}(\.(exe|com|bat|cmd|scr|pif|ps1|vbs|vbe|jse?|wsf|hta|lnk|msi|cpl|jar)\b|\b(cmd|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)\b)[^<]{0,400}\/S\s*\/Launch\b`],
      ['src/rules/encoding-threats.yar', String.raw`\{\\object\b[^}]{0,4096}\\objclass\s+Equation`],
      ['src/rules/encoding-threats.yar', String.raw`\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}DDEAUTO`],
      ['src/rules/encoding-threats.yar', String.raw`\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}IMPORT`],
      ['src/rules/encoding-threats.yar', String.raw`\\field\s*\{[^}]{0,4096}\\fldinst\s+[^}]{0,4096}INCLUDETEXT`],
      ['src/rules/jar-threats.yar', String.raw`new\s+URLClassLoader\s*\([\s\S]{0,2000}https?:\/\/[^\s"'<>]{4,200}\.(jar|class)\b|https?:\/\/[^\s"'<>]{4,200}\.(jar|class)\b[\s\S]{0,2000}new\s+URLClassLoader\s*\(`],
      ['src/rules/script-threats.yar', String.raw`handler\s*[=:]\s*\{[^}]{0,4096}apply\s*:`],
      ['src/rules/script-threats.yar', String.raw`handler\s*[=:]\s*\{[^}]{0,4096}get\s*:`],
      ['src/rules/script-threats.yar', String.raw`(?:echo|printf|cat\s+>>?)[^\r\n]{0,400}>>?\s*[^\r\n]{0,80}\.ssh\/authorized_keys\b`],
      ['src/rules/script-threats.yar', String.raw`<<-?\s*['"]?\w+(?!\w)['"]?[\s\S]{20,4096}?\b\w+\s*\|\s*(?:ba)?sh\b`],
      ['src/rules/script-threats.yar', String.raw`<<-?\s*['"]?\w+(?!\w)['"]?[\s\S]{20,4096}?\bpython\d?\s+-`],
      ['src/rules/script-threats.yar', String.raw`<<-?\s*['"]?\w+(?!\w)['"]?[\s\S]{20,4096}?\bperl\s+-e\s+`],
      ['src/rules/script-threats.yar', String.raw`<<-?\s*['"]?\w+(?!\w)['"]?[\s\S]{20,4096}?\bcurl\s+-d\s+@-`],
      ['src/rules/script-threats.yar', String.raw`\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['"]?[^\]'"\r\n]{1,40}['"]?\s*\]\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[`],
      ['src/rules/windows-threats.yar', String.raw`for\s*\/f[^()\r\n]{0,200}\([^)\r\n]{0,1024}finger[^)\r\n]{0,1024}\)\s*do\s+(call\s+)?%`],
    ],
  },
];

// ── `new RegExp(...)` sites that are not constant ─────────────────────────
// file → [[a piece of the site's line, how it is covered]]. `capture`: the
// decoder pass builds it while scanning the hostile runs below and every
// regex it builds there is attacked. `samples`: the regexes it builds.
// `why`: not attacked, and why.
const SCREENED = 'the analyst\'s own pattern, or a script\'s: safeRegex / ScriptEval.regexShape screens its shape and bounds its cost';
const DYNAMIC = {
  'src/app/app-yara.js': [['ruleName.replace', { why: 'a rule name, escaped, over YARA rule source' }]],
  'src/app/timeline/timeline-helpers.js': [['_TL_APACHE_ERR_LINE_RE', { samples: 'timelineApache' }]],
  'src/workers/timeline-worker-shim.js': [
    ['_TL_APACHE_ERR_LINE_RE', { samples: 'timelineApache' }],
    ['regex = new RegExp(src', { why: SCREENED }],
  ],
  'src/app/timeline/timeline-view-popovers.js': [["escAnchor + '('", { why: SCREENED }], ["'(' + tokenPattern", { why: SCREENED }]],
  'src/constants.js': [['regex = new RegExp(src', { why: SCREENED }], ['rx.flags + \'g\'', { why: SCREENED }]],
  'src/workers/encoded-worker-shim.js': [['regex = new RegExp(src', { why: SCREENED }], ['rx.flags + \'g\'', { why: SCREENED }]],
  'src/workers/ioc-extract-worker-shim.js': [['rx.flags + \'g\'', { why: SCREENED }]],
  'src/decoders/ps-mini-evaluator.js': [['re = new RegExp(pat)', { why: SCREENED }]],
  'src/decoders/applescript-obfuscation.js': [['endRe = new RegExp', { samples: 'asHandler' }], ['setRe = new RegExp', { samples: 'asHandler' }], ['chainRe = new RegExp', { capture: true }]],
  'src/decoders/base64-hex.js': [['ccRe', { capture: true }], ['b64Re', { capture: true }], ['hexContRe', { capture: true }], ['hexEscRe', { capture: true }], ['psByteRe', { capture: true }]],
  'src/decoders/cmd-eval.js': [["new RegExp('^['", { why: 'a `for /f` delims set from the script, each character escaped, as `^[…]+` (linear)' }]],
  'src/decoders/cmd-obfuscation.js': [['SENSITIVE_CMD_HEAD', { capture: true }], ["'\\\\{' + i", { capture: true }], ['globMatcher', { why: 'a glob of letters, digits and `-` (`*` runs folded to one `.*`), tested against cmdlet names from Loupe\'s table' }]],
  'src/decoders/encoding-finders.js': [['%[0-9a-fA-F]{2}', { capture: true }], ['decRe', { capture: true }], ['hexRe', { capture: true }], ['\\\\\\\\u[0-9a-fA-F]{4}', { capture: true }], ['[0-3]?[0-7]{2}', { capture: true }], ['\\\\\\\\x[0-9a-fA-F]{2}', { capture: true }], ['blobB64Re', { capture: true }], ['blobHexRe', { capture: true }], ['new RegExp(reSrc', { capture: true }]],
  'src/decoders/js-assembly.js': [['SINK_RE', { capture: true }], ['callRe', { why: 'an identifier, escaped, anchored at both ends of an argument (`^name\\s*\\(\\s*(0x…|\\d+)\\s*\\)$`)' }]],
  'src/decoders/php-obfuscation.js': [['sinkRe', { samples: 'phpSink' }]],
  'src/ioc-extract.js': [['bidiLineRe', { capture: true }], ['TROJAN_BIDI_CHARS}]`', { capture: true }], ['invisRe', { capture: true }], ['INVIS_CHARS}]`', { capture: true }]],
  'src/email-spoof.js': [['\\\\b${kw}\\\\b', { why: 'a brand keyword from Loupe\'s table between `\\b`s (linear)' }]],
  'src/lolbas-map.js': [['(?:^|[^a-z0-9_])', { why: 'a program name from Loupe\'s table, escaped, between boundaries (linear)' }]],
  'src/renderer-helpers.js': [["'<\\\\/' + name", { why: 'a tag name from the caller, `<\\/name\\b` (linear)' }]],
  'src/renderer-registry.js': [["'^' + name + ':'", { why: 'a header name from Loupe\'s list, `^name:` with the m flag (linear)' }]],
  'src/renderers/archive-tree.js': [['escapeRegex(escHtml(q))', { why: 'the analyst\'s search, escaped: a literal' }]],
  'src/renderers/osascript-renderer.js': [["'\\\\b' + pattern", { why: 'a keyword from Loupe\'s table between `\\b`s (linear)' }], ['chainRe = new RegExp', { samples: 'asChain' }], ['endRe = new RegExp', { samples: 'asHandler' }]],
  'src/renderers/pdf-renderer.js': [["_nameRe('Catalog')", { samples: 'pdfName' }], ["_nameRe('ObjStm')", { samples: 'pdfName' }], ['hdrRe', { samples: 'pdfObj' }], ["'(?<!\\\\d)' + encNum", { samples: 'pdfObj' }], ["'/' + key", { samples: 'pdfKey' }]],
  'src/renderers/svg-renderer.js': [["'\\\\b' + attr", { why: 'an event attribute name from Loupe\'s list, `\\bname\\s*=` (linear)' }]],
  'src/yara-engine.js': [['s.flags || \'\'', { why: 'rule regexes: attacked as the bundled rules (YARA inventory)' }], ['strDef._compiledRx = new RegExp', { why: 'rule regexes: attacked as the bundled rules (YARA inventory)' }], ['rx = new RegExp(strDef.pattern', { why: 'rule regexes: attacked as the bundled rules (YARA inventory)' }]],
};

// The regexes the `samples` sites build, written out (their parts come
// from constants in the same file; a change there needs a change here).
function samples(name, ctx) {
  switch (name) {
    case 'timelineApache': {
      const src = fs.readFileSync(path.join(REPO, 'src/app/timeline/timeline-helpers.js'), 'utf8');
      // The string literals of its `new RegExp(...)`, joined.
      const at = src.indexOf('const _TL_APACHE_ERR_LINE_RE = new RegExp(');
      const toks = INV.tokenize(src.slice(at, src.indexOf(');', at) + 2));
      return [[toks.filter((t) => t.t === 'string').map((t) => INV.stringValue(t)).join(''), '']];
    }
    case 'phpSink': return [[String.raw`\b(eval|assert|system|shell_exec|exec|passthru|popen|proc_open)\s*\(\s*(?:(?:escapeshellarg|escapeshellcmd|trim|urldecode|rawurldecode|stripslashes|strtolower|strtoupper|base64_decode|hex2bin|gzinflate|gzdecode|str_rot13)\s*\(\s*){0,3}\$(cmd|a_b)\b`, 'g']];
    case 'pdfName': {
      // PdfRenderer._nameRe
      const n = (name) => '/' + Array.from(name, (ch) => {
        const h = ch.charCodeAt(0).toString(16).padStart(2, '0');
        return '(?:' + ch + '|#' + h[0] + '[' + h[1].toLowerCase() + h[1].toUpperCase() + '])';
      }).join('') + '(?![^\\s\\x00/<>\\[\\]()%{}])';
      return [[n('Type') + '[\\s\\x00]*' + n('Catalog'), ''], [n('Type') + '[\\s\\x00]*' + n('ObjStm'), 'g']];
    }
    case 'pdfObj': return [[String.raw`\b12\s+0\s+obj\b`, 'g'], [String.raw`(?<!\d)12\s+0\s+obj\b`, 'g']];
    case 'pdfKey': return [[String.raw`/JS\s*[(<](?!<)`, 'g'], [String.raw`/URI\s*[(<](?!<)`, 'g']];
    case 'asChain': return ctx.applescript || [];
    // An identifier, escaped, in the handler and loop shapes.
    case 'asHandler': return [
      [String.raw`^[ \t]*end\s+handler_1\b[^\r\n]*$`, 'im'],
      [String.raw`^[ \t]*set\s+var_1\s+to\s+(.{1,8192})$`, 'gim'],
      [String.raw`^[ \t]*set\s+([_A-Za-z][A-Za-z0-9_]{0,63})\s+to\s+(?:\(\s*contents\s+of\s+item_1\s*\)|item_1)\s*$`, 'gim'],
    ];
    default: throw new Error('no samples named ' + name);
  }
}

// ── Capturing the decoders' run-time regexes ──────────────────────────────
function detectorFiles() {
  const py = fs.readFileSync(path.join(REPO, 'scripts', 'build', 'js_sources.py'), 'utf8');
  const m = /_DETECTOR_FILES\s*=\s*\[([\s\S]*?)\n\]/.exec(py);
  return Array.from(m[1].matchAll(/'(src\/[^']+\.js)'/g)).map((x) => x[1]);
}

async function captureDynamic() {
  const built = [];
  let where = null; // line → file map, filled after load
  class CaptureRegExp extends RegExp {
    constructor(p, f) {
      super(p, f);
      built.push({ source: this.source, flags: this.flags, stack: new Error().stack });
    }
  }
  const files = ['src/constants.js', 'src/util/url-normalize.js', 'src/ioc-extract.js', 'src/util/cipher.js', 'vendor/pako.min.js',
    'src/decompressor.js', ...detectorFiles(), 'src/encoded-reassembler.js', 'src/file-format.js', 'src/text-shape.js', 'src/renderer-registry.js'];
  const { sandbox: L, manifest } = loadModulesWithManifest(files, {
    shims: { RegExp: CaptureRegExp },
    expose: ['EncodedContentDetector', 'lfNormalize', 'extractInterestingStringsCore', 'RendererRegistry'],
  });
  // Lines of the concatenated script → [file, line].
  const starts = [];
  let line = 1;
  for (const f of manifest.files) {
    line += 2; // the `// ─── load-bundle: … ───` header and the newline before it
    starts.push({ rel: f.rel, line });
    line += (fs.readFileSync(f.abs, 'utf8').match(/\n/g) || []).length;
  }
  where = (stack) => {
    for (const fr of String(stack).split('\n').slice(1)) {
      const m = /load-bundle:concatenated:(\d+):\d+/.exec(fr);
      if (!m) continue;
      const n = +m[1];
      let s = null;
      for (const st of starts) { if (st.line <= n) s = st; else break; }
      if (s && s.rel.startsWith('src/')) return [s.rel, n - s.line + 1];
    }
    return null;
  };
  // Hostile runs, short, through every tag; then the deobfuscation corpus
  // (one seed), which reaches the finders that need a real construct.
  const inputs = H.cases(1500, { tags: H.TAGS, chars: [' ', '\n', 'a', '0', '"', '\\', '%', '&', '<', '{', '$'], afterChars: [' ', 'a'] })
    .map((c) => ({ text: c.make(), tag: c.tag }));
  const D = require('../../scripts/misc/deobf_depth.js');
  for (const s of D.corpus({ seeds: 1 })) inputs.push({ text: s.text, tag: '', ext: s.ext });
  // Text that reaches the Trojan Source and invisible-character checks.
  inputs.push({ text: 'let a = 1; // \u202Eevil\u202C\nconst pas\u200Bsword = "x";\n', tag: 'js' });
  for (const inp of inputs) {
    const det = new L.EncodedContentDetector();
    try { await det.scan(L.lfNormalize(inp.text), new TextEncoder().encode(inp.text), { fileType: inp.ext || '', formatTag: inp.tag }); } catch (_) { /* a finder that throws is not this test's business */ }
    try { L.extractInterestingStringsCore(inp.text, {}); } catch (_) { /* as above */ }
  }
  const out = [];
  for (const b of built) {
    const w = where(b.stack);
    if (w) out.push({ file: w[0], line: w[1], source: b.source, flags: b.flags });
  }
  return out;
}

// ── The test ──────────────────────────────────────────────────────────────

const key = (file, source) => file + '\u0000' + source;
const exemptOf = new Map();
for (const g of EXEMPT) for (const [file, source, maxLen] of g.regexes) exemptOf.set(key(file, source), { why: g.why, maxLen });

test('regex inventory: every literal compiles, every dynamic site is listed', () => {
  const { regexes, dynamic } = INV.jsInventory();
  assert.ok(regexes.length > 3000, 'the tokenizer found ' + regexes.length + ' regexes: has it lost its way?');
  for (const r of regexes) {
    assert.ok(r.kind !== 'literal' || r.closed, r.file + ':' + r.line + ': an unterminated regex literal (the tokenizer read a division as a regex?)');
    assert.doesNotThrow(() => new RegExp(r.source, r.flags), r.file + ':' + r.line + ': /' + r.source + '/' + r.flags + ' does not compile');
  }
  const unlisted = [];
  const used = new Set();
  for (const d of dynamic) {
    const entries = DYNAMIC[d.file] || [];
    const hit = entries.findIndex(([piece]) => d.text.includes(piece));
    if (hit < 0) unlisted.push(d.file + ':' + d.line + ': ' + d.text);
    else used.add(d.file + '\u0000' + hit);
  }
  assert.deepEqual(unlisted, [], 'a `new RegExp` built at run time that DYNAMIC does not list:\n' + unlisted.join('\n'));
  const stale = [];
  for (const [file, entries] of Object.entries(DYNAMIC)) entries.forEach(([piece], i) => { if (!used.has(file + '\u0000' + i)) stale.push(file + ': ' + piece); });
  assert.deepEqual(stale, [], 'DYNAMIC lists sites that are gone:\n' + stale.join('\n'));
  const yctx = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
  const inv = new Set(regexes.concat(INV.yaraInventory(yctx.YaraEngine)).map((r) => key(r.file, r.source)));
  const gone = [...exemptOf.keys()].filter((k) => !inv.has(k)).map((k) => k.replace('\u0000', ': '));
  assert.deepEqual(gone, [], 'EXEMPT names regexes that are gone (remove them):\n' + gone.join('\n'));
});

test('regexes take near-linear time and bounded stack on long runs', { timeout: 900_000 }, async () => {
  const { regexes, dynamic } = INV.jsInventory();
  const ctx = loadModules(['src/constants.js', 'src/yara-engine.js'], { expose: ['YaraEngine'] });
  // A rule regex JavaScript cannot compile never runs (YaraEngine records
  // it as invalid): nothing to attack.
  const yara = INV.yaraInventory(ctx.YaraEngine).filter((r) => { try { new RegExp(r.source, r.flags); return true; } catch (_) { return false; } });
  const list = regexes.concat(yara);

  // The run-time regexes: captured, and the written-out samples.
  const captured = await captureDynamic();
  const capSites = new Set();
  // (A script's pattern with more than one unbounded quantifier, which
  // `regexShape` refuses: JsEval runs it only on a subject the ways
  // counted on are few, `ScriptEval.regexWays`, call by call. Not
  // attacked on long runs it is never given.)
  const SE = require('../../scripts/misc/deobf_depth.js').loadLoupe({}).ScriptEval;
  const perCall = (c) => !SE.regexShape(c.source, c.flags || '') && !!SE.regexTree(c.source, c.flags || '');
  for (const c of captured) {
    const d = dynamic.find((x) => x.file === c.file && x.line === c.line);
    if (!d) continue;
    capSites.add(d.file + ':' + d.line);
    if (perCall(c)) continue;
    list.push({ file: c.file, line: c.line, source: c.source, flags: c.flags, kind: 'captured' });
  }
  const missing = [];
  const sampleNames = new Set();
  for (const d of dynamic) {
    const e = (DYNAMIC[d.file] || []).find(([piece]) => d.text.includes(piece));
    if (!e) continue;
    if (e[1].capture && !capSites.has(d.file + ':' + d.line)) missing.push(d.file + ':' + d.line + ': ' + d.text);
    if (e[1].samples) sampleNames.add(d.file + '\u0000' + e[1].samples);
  }
  assert.deepEqual(missing, [], 'DYNAMIC says these are captured, but the hostile scan never built them (give `samples` instead):\n' + missing.join('\n'));
  for (const s of sampleNames) {
    const [file, name] = s.split('\u0000');
    const applescript = captured.filter((c) => c.file === 'src/decoders/applescript-obfuscation.js').map((c) => [c.source, c.flags]);
    for (const [source, flags] of samples(name, { applescript })) list.push({ file, line: 0, source, flags, kind: 'sample' });
  }

  // One attack per distinct pattern.
  const byKey = new Map();
  for (const r of list) {
    const k = r.source + '\u0000' + r.flags;
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(r);
  }
  const keys = [...byKey.keys()];
  const results = await ATK.attackAll(keys.map((k) => byKey.get(k)[0]), { hangMs: 10_000, workers: 2 });

  const bad = [];
  const slowExempt = [];
  results.forEach((res, i) => {
    const sites = byKey.get(keys[i]);
    if (res.error) { bad.push(sites[0].file + ':' + sites[0].line + ': the attack failed: ' + res.error); return; }
    if (!res.flagged.length) return;
    const f = res.flagged[0];
    const what = f.kind === 'stack' ? 'overflows the backtracking stack on ' + (f.n / 1e6) + ' M characters'
      : f.kind === 'hang' ? 'did not finish'
        : f.kind + ' (' + f.ms + ' ms at ' + f.n + ' characters' + (f.ratio ? ', ×' + f.ratio + ' at twice the size' : '') + ')';
    const pending = sites.filter((s) => !exemptOf.has(key(s.file, s.source)));
    if (pending.length) {
      const at = pending.map((s) => s.file + ':' + (s.line || s.rule + ' ' + s.id)).join(', ');
      bad.push(at + '\n    /' + sites[0].source.slice(0, 160) + '/' + sites[0].flags + '\n    ' + what + ' on ' + JSON.stringify(f.prefix || '').slice(0, 40) + ' + ' + JSON.stringify(f.pump) + ' × n + ' + JSON.stringify(f.suffix || ''));
      return;
    }
    for (const s of sites) {
      const g = exemptOf.get(key(s.file, s.source));
      if (g && g.maxLen) {
        const ms = ATK.worstAt(s.source, s.flags, g.maxLen);
        if (ms > 50) slowExempt.push(s.file + ': /' + s.source.slice(0, 80) + '/ takes ' + ms.toFixed(0) + ' ms at its bound of ' + g.maxLen + ' characters');
      }
    }
  });
  assert.deepEqual(bad, [], bad.length + ' regex(es) backtrack on long runs: fix them, or exempt them in EXEMPT with the reason they may stay\n\n' + bad.join('\n\n'));
  assert.deepEqual(slowExempt, [], 'exempt for being short, but slow at the length they can see:\n' + slowExempt.join('\n'));
});
