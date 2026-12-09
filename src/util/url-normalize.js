'use strict';
// ════════════════════════════════════════════════════════════════════════════
// url-normalize.js — Decode common URL / host obfuscation tricks so the IOC
// extractor surfaces the canonical form alongside the original.
//
// Single source of truth for "given a URL string captured by the regex,
// is there a deobfuscated equivalent worth emitting as a sibling IOC?".
// Mounted alongside `src/util/ipv4.js` and consumed from
// `src/ioc-extract.js::processUrl` (host + IOC worker bundle) and
// `src/decoders/ioc-extract.js` (decoded-payload pass).
//
// Surface (single global, no module system per project conventions):
//
//   UrlNormalizeUtil.normalizeUrl(url) → {
//     original:        string,
//     normalized:      string,         // === original when nothing changed
//     changed:         boolean,
//     transformations: string[],       // e.g. ['unicode-escape','hex-ip']
//     hostIsIp:        boolean,        // true if normalized host is dotted-quad
//     normalizedHost:  string|null,    // bare host (no port/userinfo)
//   } | null
//
// Returns null only for non-strings or empty input. Otherwise always returns
// an object (`changed === false` when no transformation applied).
//
// Decoding scope (what we DO):
//   • `\uXXXX` and `\xHH` escape decoding inline (independent of the
//     run-length floors used by EncodedContentDetector finders — a single
//     escape is enough). Up to 3 stable passes for nested escapes.
//   • Percent-decoding inside the host AND path; query string is left alone
//     (legitimate `%20` etc. shouldn't be rewritten).
//   • Numeric host normalisation in classic `inet_aton` style:
//       - integer (`http://3232235521/`)
//       - hex integer (`http://0xC0A80101/`)
//       - dotted forms with mixed hex / octal / decimal parts, 1-4 parts
//         each (`http://0xC0.0xA8.0x01.0x01/`, `http://0300.0250.01.01/`)
//
// Out of scope (deliberately):
//   • IPv6 numeric obfuscation (rare in the wild, would balloon scope).
//   • HTML-entity-encoded URLs (the EncodedContentDetector finders catch
//     long contiguous runs already; embedded single entities are noise-prone).
//   • Punycode / IDN — already handled by `_parseUrlHost`/tldts in pushIOC.
//   • URL constructor canonicalisation (case-folding, port normalisation,
//     trailing `/`) — would over-normalise legitimate URLs and on some
//     hosts throw on otherwise-valid inputs.
//
// CSP-safe: pure string parsing, no `eval`, no `new Function`, no network.
// Worker-safe: no DOM, no globals beyond what's named here.
// ════════════════════════════════════════════════════════════════════════════

const UrlNormalizeUtil = (function () {
  // Defensive cap. URLs longer than this are almost certainly already noise
  // (binary garbage that happened to start with `http://`); skipping them
  // keeps the worker hot loop O(short-strings) regardless of the input size.
  const MAX_LEN = 8192;

  // ── Inline-escape decoder ──────────────────────────────────────────────
  // Decodes `\uXXXX`, `\u{X..}`, and `\xHH`. Returns the decoded string and
  // a flag indicating whether anything was actually replaced.
  function _decodeInlineEscapes(s) {
    if (typeof s !== 'string' || s.length === 0) return { out: s, changed: false };
    if (s.indexOf('\\') < 0) return { out: s, changed: false };
    let changed = false;
    // `\u{H..}` first — the braces contain a hex codepoint. Cap the inner
    // length at 6 hex digits (max valid Unicode codepoint is 0x10FFFF).
    let out = s.replace(/\\u\{([0-9A-Fa-f]{1,6})\}/g, (_, hex) => {
      const cp = parseInt(hex, 16);
      if (!Number.isFinite(cp) || cp > 0x10FFFF) return _;
      changed = true;
      try { return String.fromCodePoint(cp); } catch (_e) { return _; }
    });
    // `\uXXXX` — exactly 4 hex digits.
    out = out.replace(/\\u([0-9A-Fa-f]{4})/g, (_, hex) => {
      changed = true;
      return String.fromCharCode(parseInt(hex, 16));
    });
    // `\xHH` — exactly 2 hex digits. Sequences like `\x` followed by
    // non-hex remain literal.
    out = out.replace(/\\x([0-9A-Fa-f]{2})/g, (_, hex) => {
      changed = true;
      return String.fromCharCode(parseInt(hex, 16));
    });
    return { out, changed };
  }

  // ── Percent-decoder (best-effort; never throws) ────────────────────────
  // `decodeURIComponent` would throw on a stray `%` — fall back to per-token
  // decoding so a partially-encoded host still produces useful output.
  function _decodePercent(s) {
    if (typeof s !== 'string' || s.indexOf('%') < 0) return { out: s, changed: false };
    try {
      const decoded = decodeURIComponent(s);
      return { out: decoded, changed: decoded !== s };
    } catch (_) { /* fall through */ }
    let changed = false;
    const out = s.replace(/%([0-9A-Fa-f]{2})/g, (m, hex) => {
      try {
        const r = decodeURIComponent('%' + hex);
        if (r !== m) changed = true;
        return r;
      } catch (_) { return m; }
    });
    return { out, changed };
  }

  // ── Numeric-IP host classifier ──────────────────────────────────────────
  // Implements classic BSD `inet_aton`-style parsing:
  //   • 1 part — full 32-bit address.
  //   • 2 parts — A.(B as 24-bit).
  //   • 3 parts — A.B.(C as 16-bit).
  //   • 4 parts — A.B.C.D.
  // Each part may be decimal, hex (`0x…`), or octal (leading-`0`).
  // Returns the dotted-quad string when the input parses cleanly to a valid
  // 32-bit address, or null otherwise. Rejects parts with values outside
  // their allowed bit-width.
  function _normalizeNumericHost(host) {
    if (typeof host !== 'string' || host.length === 0) return null;
    // Strip a single trailing `.` (some BSD parsers accept it; we tolerate it).
    let h = host;
    if (h.endsWith('.') && h.length > 1) h = h.slice(0, -1);
    // Already a strict dotted-quad? Hand it back unchanged so the caller
    // can still emit the IP sibling. We don't reject leading-zero octets
    // here because the strict dotted form may have been the original input;
    // if the caller wants strict validation it has Ipv4Util.
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
      const partsDec = h.split('.').map(Number);
      if (partsDec.every(p => p >= 0 && p <= 255)) {
        // Reject the all-zeros sentinel only — every other 0.x.x.x value
        // is a plausible obfuscation result the analyst should see.
        if (partsDec[0] === 0 && partsDec[1] === 0 && partsDec[2] === 0 && partsDec[3] === 0) return null;
        return partsDec.join('.');
      }
      return null;
    }
    const parts = h.split('.');
    if (parts.length < 1 || parts.length > 4) return null;
    const numeric = [];
    for (const p of parts) {
      if (p.length === 0) return null;
      let n;
      if (/^0[xX][0-9A-Fa-f]+$/.test(p)) {
        if (p.length > 10) return null;          // 0x + 8 hex max → 32 bits
        n = parseInt(p.slice(2), 16);
      } else if (/^0[0-7]+$/.test(p)) {
        if (p.length > 12) return null;          // 11 octal digits ≥ 32 bits
        n = parseInt(p, 8);
      } else if (/^[0-9]+$/.test(p)) {
        if (p.length > 10) return null;          // 4294967295 has 10 digits
        n = parseInt(p, 10);
      } else {
        return null;
      }
      if (!Number.isFinite(n) || n < 0) return null;
      numeric.push(n);
    }
    // Bit-width caps per inet_aton rules.
    const caps = {
      1: [0xFFFFFFFF],
      2: [0xFF, 0xFFFFFF],
      3: [0xFF, 0xFF, 0xFFFF],
      4: [0xFF, 0xFF, 0xFF, 0xFF],
    }[numeric.length];
    for (let i = 0; i < numeric.length; i++) {
      if (numeric[i] > caps[i]) return null;
    }
    // Compose the 32-bit address.
    let addr;
    if (numeric.length === 1) {
      addr = numeric[0];
    } else if (numeric.length === 2) {
      addr = ((numeric[0] & 0xFF) << 24) >>> 0;
      addr = (addr + (numeric[1] & 0xFFFFFF)) >>> 0;
    } else if (numeric.length === 3) {
      addr = ((numeric[0] & 0xFF) << 24) >>> 0;
      addr = (addr + ((numeric[1] & 0xFF) << 16)) >>> 0;
      addr = (addr + (numeric[2] & 0xFFFF)) >>> 0;
    } else {
      addr = ((numeric[0] & 0xFF) << 24) >>> 0;
      addr = (addr + ((numeric[1] & 0xFF) << 16)) >>> 0;
      addr = (addr + ((numeric[2] & 0xFF) << 8)) >>> 0;
      addr = (addr + (numeric[3] & 0xFF)) >>> 0;
    }
    if (addr < 0 || addr > 0xFFFFFFFF) return null;
    const o0 = (addr >>> 24) & 0xFF;
    const o1 = (addr >>> 16) & 0xFF;
    const o2 = (addr >>> 8) & 0xFF;
    const o3 = addr & 0xFF;
    // Reject the all-zeros sentinel only. Anything else (including the
    // 0.x.y.z "this network" range) is a plausible obfuscation outcome
    // and should surface so the analyst can decide.
    if (addr === 0) return null;
    // For plain bare integers ≤ 255 the result is necessarily 0.0.0.N,
    // which is almost always a numeric coincidence rather than a URL —
    // suppress that specific shape to keep noise down. We can detect it
    // post-hoc: a 1-part numeric host that resolved to o0===o1===o2===0
    // came from an integer ≤ 255.
    if (numeric.length === 1 && o0 === 0 && o1 === 0 && o2 === 0) return null;
    return `${o0}.${o1}.${o2}.${o3}`;
  }

  // ── Minimal URL splitter (no `URL` constructor) ─────────────────────────
  // Produces { scheme, userinfo, host, port, path, query, fragment } so each
  // piece can be transformed independently. Avoids the `URL` constructor
  // which (a) over-canonicalises legitimate URLs and (b) throws on
  // obfuscated hosts on some engines, defeating the whole point.
  function _splitUrl(url) {
    if (typeof url !== 'string') return null;
    const m = /^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\/([^\/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/.exec(url);
    if (!m) return null;
    const scheme = m[1];
    const authority = m[2];
    const path = m[3] || '';
    const query = m[4] || '';
    const fragment = m[5] || '';
    let userinfo = '';
    let hostport = authority;
    const at = authority.lastIndexOf('@');
    if (at >= 0) {
      userinfo = authority.slice(0, at);
      hostport = authority.slice(at + 1);
    }
    let host = hostport;
    let port = '';
    // IPv6 literal in brackets — preserve.
    if (hostport.startsWith('[')) {
      const close = hostport.indexOf(']');
      if (close < 0) return null;
      host = hostport.slice(0, close + 1);
      const rest = hostport.slice(close + 1);
      if (rest.startsWith(':')) port = rest.slice(1);
    } else {
      const colon = hostport.lastIndexOf(':');
      if (colon >= 0) {
        host = hostport.slice(0, colon);
        port = hostport.slice(colon + 1);
      }
    }
    return { scheme, userinfo, host, port, path, query, fragment };
  }

  function _joinUrl(p) {
    let auth = '';
    if (p.userinfo) auth = p.userinfo + '@';
    auth += p.host;
    if (p.port !== '' && p.port !== undefined && p.port !== null) auth += ':' + p.port;
    return p.scheme + '://' + auth + p.path + p.query + p.fragment;
  }

  // ── Public entry point ──────────────────────────────────────────────────
  function normalizeUrl(url) {
    if (typeof url !== 'string') return null;
    if (url.length === 0 || url.length > MAX_LEN) return null;

    const transformations = [];

    // Pass 1 — inline escape decoding on the whole URL. Iterate up to 3
    // times to handle nested escapes (`\\u005Cu0065…` shapes); stop early
    // on no-change.
    let working = url;
    let escapeChanged = false;
    for (let i = 0; i < 3; i++) {
      const r = _decodeInlineEscapes(working);
      if (!r.changed) break;
      working = r.out;
      escapeChanged = true;
    }
    if (escapeChanged) transformations.push('unicode-escape');

    // Re-split now that escapes are gone (the `://` may have been escaped).
    const parts = _splitUrl(working);
    if (!parts) {
      // Couldn't split; if we still applied an escape transform return the
      // partially-decoded form so callers can at least surface that.
      if (escapeChanged) {
        return {
          original: url,
          normalized: working,
          changed: working !== url,
          transformations,
          hostIsIp: false,
          normalizedHost: null,
        };
      }
      return {
        original: url,
        normalized: url,
        changed: false,
        transformations,
        hostIsIp: false,
        normalizedHost: null,
      };
    }

    // Pass 2 — percent-decode the HOST.
    const hostDec = _decodePercent(parts.host);
    if (hostDec.changed) {
      parts.host = hostDec.out;
      if (transformations.indexOf('percent-encoding') < 0) {
        transformations.push('percent-encoding');
      }
    }

    // Pass 3 — percent-decode the PATH (query left alone).
    if (parts.path) {
      const pathDec = _decodePercent(parts.path);
      if (pathDec.changed) {
        parts.path = pathDec.out;
        if (transformations.indexOf('percent-encoding') < 0) {
          transformations.push('percent-encoding');
        }
      }
    }

    // Pass 4 — numeric host normalisation. Only fires on hosts that look
    // numeric — letters in the host short-circuit so `evil.com` is left
    // alone. Bracketed IPv6 literals are also left alone.
    let hostIsIp = false;
    let normalizedHost = parts.host;
    if (parts.host && !parts.host.startsWith('[')) {
      // A host is "numeric-looking" if every char is a digit, dot, or hex
      // prefix — i.e. could plausibly be an inet_aton form.
      if (/^[0-9A-Fa-fxX.]+$/.test(parts.host) && /\d/.test(parts.host)) {
        const dotted = _normalizeNumericHost(parts.host);
        if (dotted) {
          hostIsIp = true;
          normalizedHost = dotted;
          if (dotted !== parts.host) {
            parts.host = dotted;
            // Tag the specific transformation kind so the IOC note is
            // useful; treat hex/octal/integer all as the same family.
            transformations.push('numeric-ip');
          }
        }
      } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(parts.host)) {
        // Strict dotted-quad — surface as an IP without claiming a transform.
        hostIsIp = true;
      }
    }

    const normalized = _joinUrl(parts);
    return {
      original: url,
      normalized,
      changed: normalized !== url,
      transformations,
      hostIsIp,
      normalizedHost,
    };
  }

  // ── Hosts a download command names without a scheme ───────────────────
  //
  // `curl -sLko f.hta dl.example.com/a` and `wget host/p` fetch
  // `http://dl.example.com/a`: curl and wget take an argument without a
  // scheme as a URL. The arguments of each `curl` / `wget` command are read
  // as those tools read them, and a host is taken only where every word
  // before it is known: an option of the tool (`curl --help all`, `wget
  // --help`) and the value it takes (`-o file`, `-H 'x: y'`, `-sLko file`,
  // `--output=file`), or another host, address or URL. Any other word (an
  // option it does not know, a variable, prose: "curl up with ASP.NET")
  // ends the reading of that command. A name whose last label is a file's
  // extension (`out.txt`, `x.hta`) is not taken. The command is a command
  // word where a command starts (`atCommand`), not a word of prose
  // (`Curl`). Returns [{ value, host, offset, length }]: the value as
  // written. Linear: each command is read once, to its end (`&`, `|`, `;`,
  // `)`, a line end), at most CMD_CHARS characters.
  const FETCH_CMD = /(?:^|[^\w.-])((?:curl|wget)(?:\.exe)?)(?=[ \t]|["'][ \t])/gi; /* safeRegex: builtin */
  // Words after which the next word is a command (`cmd /c curl`, `sudo
  // wget`, `do curl`); `echo curl …` is not one.
  const LAUNCH_WORDS = new Set(['/c', '/k', '/r', 'start', 'call', 'sudo', 'exec', 'do', 'then', 'else', 'nohup', 'time', 'env', 'xargs', 'cmd', 'cmd.exe',
    'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe', '-c', '-command', 'busybox', 'command', 'doas', 'runas', '/b', '/min', '/wait']);
  // sudo's and doas's options that take a value (`sudo -u root wget …`).
  const SUDO_ARG = 'CDghpRrtTUu';
  const BOUNDARY = '\n\r&|;(`{';
  // Is the word at `at` (or the path it ends) where a command starts?
  function atCommand(s, at, quoted) {
    let i = at;
    // (A path to it: `C:\Windows\System32\curl.exe`, `/usr/bin/curl`, or
    // one in quotes, `"C:\Program Files\curl\curl.exe"`.)
    if (quoted) {
      let n = 0;
      while (i > 0 && n++ < 260 && s[i - 1] !== quoted && s[i - 1] !== '\n' && s[i - 1] !== '\r') i--;
      if (i === 0 || s[i - 1] !== quoted) return false;
      i--;
    } else if (i > 0 && (s[i - 1] === '\\' || s[i - 1] === '/')) { let n = 0; while (i > 0 && n++ < 260 && /[\w:\\/.-]/.test(s[i - 1])) i--; }
    // The words before it, back to where the command starts (at most 16).
    const words = [];
    let n = 0;
    for (;;) {
      while (i > 0 && n++ < 256 && (s[i - 1] === ' ' || s[i - 1] === '\t' || s[i - 1] === '"' || s[i - 1] === "'")) i--;
      if (i === 0 || BOUNDARY.includes(s[i - 1])) break;
      if (words.length >= 16 || n > 256) return false;
      let j = i;
      while (j > 0 && n++ < 256 && !/[\s"'&|;(`{]/.test(s[j - 1])) j--;
      words.push(s.slice(j, i).toLowerCase());
      i = j;
    }
    if (!words.length) return true;
    if (LAUNCH_WORDS.has(words[0])) return true;
    // sudo or doas and their options: `sudo -u root -E wget`.
    for (let k = words.length - 1; k >= 1; k--) {
      if (!/(?:^|\/)(?:sudo|doas)$/.test(words[k])) continue;
      let ok = true;
      for (let w = k - 1; w >= 0 && ok; w--) {
        const x = words[w];
        if (x[0] !== '-' || x === '-' || x === '--') { ok = false; break; }
        if (x[1] === '-') { if (/^--(?:user|group|host|prompt|role|type|command-timeout|other-user|chdir|chroot|close-from)$/.test(x)) w--; continue; }
        if (SUDO_ARG.includes(x[x.length - 1])) w--;
      }
      if (ok) return true;
    }
    return false;
  }
  // Options of curl 8 (`curl --help all`) and wget 1.25 (`wget --help`):
  // those that take a value (the next word, or the rest of the word) and
  // those that do not. (`-h`, `--help`: not a fetch.)
  const CURL_SHORT_ARG = 'ACDEFHKPQTUXYbcdemortuwxyz';
  const CURL_SHORT_FLAG = '#012346:BGIJLMNORSVZafgijklnpqsv';
  const CURL_LONG_ARG = new Set(['abstract-unix-socket', 'alt-svc', 'aws-sigv4', 'cacert', 'capath', 'cert', 'cert-type', 'ciphers', 'config',
    'connect-timeout', 'connect-to', 'continue-at', 'cookie', 'cookie-jar', 'create-file-mode', 'crlfile', 'curves', 'data', 'data-ascii',
    'data-binary', 'data-raw', 'data-urlencode', 'delegation', 'dns-interface', 'dns-ipv4-addr', 'dns-ipv6-addr', 'dns-servers', 'doh-url',
    'dump-header', 'ech', 'egd-file', 'engine', 'etag-compare', 'etag-save', 'expect100-timeout', 'form', 'form-string', 'ftp-account',
    'ftp-alternative-to-user', 'ftp-method', 'ftp-port', 'ftp-ssl-ccc-mode', 'happy-eyeballs-timeout-ms', 'haproxy-clientip', 'header', 'hostpubmd5',
    'hostpubsha256', 'hsts', 'interface', 'ip-tos', 'ipfs-gateway', 'json', 'keepalive-cnt', 'keepalive-time', 'key', 'key-type', 'knownhosts',
    'krb', 'libcurl', 'limit-rate', 'local-port', 'login-options', 'mail-auth', 'mail-from', 'mail-rcpt', 'max-filesize', 'max-redirs', 'max-time',
    'netrc-file', 'noproxy', 'oauth2-bearer', 'output', 'output-dir', 'parallel-max', 'parallel-max-host', 'pass', 'pinnedpubkey', 'preproxy',
    'proto', 'proto-default', 'proto-redir', 'proxy', 'proxy-cacert', 'proxy-capath', 'proxy-cert', 'proxy-cert-type', 'proxy-ciphers',
    'proxy-crlfile', 'proxy-header', 'proxy-key', 'proxy-key-type', 'proxy-pass', 'proxy-pinnedpubkey', 'proxy-service-name', 'proxy-tls13-ciphers',
    'proxy-tlsauthtype', 'proxy-tlspassword', 'proxy-tlsuser', 'proxy-user', 'proxy1.0', 'pubkey', 'quote', 'random-file', 'range', 'rate',
    'referer', 'request', 'request-target', 'resolve', 'retry', 'retry-delay', 'retry-max-time', 'sasl-authzid', 'service-name', 'sigalgs', 'socks4',
    'socks4a', 'socks5', 'socks5-gssapi-service', 'socks5-hostname', 'speed-limit', 'speed-time', 'ssl-sessions', 'stderr', 'telnet-option',
    'tftp-blksize', 'time-cond', 'tls-max', 'tls13-ciphers', 'tlsauthtype', 'tlspassword', 'tlsuser', 'trace', 'trace-ascii', 'trace-config',
    'unix-socket', 'upload-file', 'upload-flags', 'url', 'url-query', 'user', 'user-agent', 'variable', 'vlan-priority', 'write-out']);
  const CURL_LONG_FLAG = new Set(['anyauth', 'append', 'basic', 'ca-native', 'cert-status', 'compressed', 'compressed-ssh', 'create-dirs', 'crlf',
    'digest', 'disable', 'disable-eprt', 'disable-epsv', 'disallow-username-in-url', 'doh-cert-status', 'doh-insecure', 'dump-ca-embed', 'fail',
    'fail-early', 'fail-with-body', 'false-start', 'follow', 'form-escape', 'ftp-create-dirs', 'ftp-pasv', 'ftp-pret', 'ftp-skip-pasv-ip',
    'ftp-ssl-ccc', 'ftp-ssl-control', 'get', 'globoff', 'haproxy-protocol', 'head', 'http0.9', 'http1.0', 'http1.1', 'http2',
    'http2-prior-knowledge', 'http3', 'http3-only', 'ignore-content-length', 'insecure', 'ipv4', 'ipv6', 'junk-session-cookies', 'list-only',
    'location', 'location-trusted', 'mail-rcpt-allowfails', 'manual', 'metalink', 'mptcp', 'negotiate', 'netrc', 'netrc-optional', 'next', 'no-alpn',
    'no-buffer', 'no-clobber', 'no-keepalive', 'no-npn', 'no-progress-meter', 'no-sessionid', 'ntlm', 'ntlm-wb', 'out-null', 'parallel',
    'parallel-immediate', 'path-as-is', 'post301', 'post302', 'post303', 'progress-bar', 'proxy-anyauth', 'proxy-basic', 'proxy-ca-native',
    'proxy-digest', 'proxy-http2', 'proxy-insecure', 'proxy-negotiate', 'proxy-ntlm', 'proxy-ssl-allow-beast', 'proxy-ssl-auto-client-cert',
    'proxy-tlsv1', 'proxytunnel', 'raw', 'remote-header-name', 'remote-name', 'remote-name-all', 'remote-time', 'remove-on-error',
    'retry-all-errors', 'retry-connrefused', 'sasl-ir', 'show-error', 'show-headers', 'silent', 'skip-existing', 'socks5-basic', 'socks5-gssapi',
    'socks5-gssapi-nec', 'ssl', 'ssl-allow-beast', 'ssl-auto-client-cert', 'ssl-no-revoke', 'ssl-reqd', 'ssl-revoke-best-effort', 'sslv2', 'sslv3',
    'styled-output', 'suppress-connect-headers', 'tcp-fastopen', 'tcp-nodelay', 'tftp-no-options', 'tls-earlydata', 'tlsv1', 'tlsv1.0', 'tlsv1.1',
    'tlsv1.2', 'tlsv1.3', 'tr-encoding', 'trace-ids', 'trace-time', 'use-ascii', 'verbose', 'version', 'xattr']);
  const WGET_LONG_ARG = new Set(['accept', 'accept-regex', 'append-output', 'backups', 'base', 'bind-address', 'body-data', 'body-file',
    'ca-certificate', 'ca-directory', 'certificate', 'certificate-type', 'ciphers', 'compression', 'config', 'connect-timeout', 'crl-file',
    'cut-dirs', 'default-page', 'directory-prefix', 'dns-timeout', 'domains', 'exclude-directories', 'exclude-domains', 'execute', 'follow-tags',
    'ftp-password', 'ftp-user', 'header', 'hsts-file', 'http-password', 'http-user', 'ignore-tags', 'include-directories', 'input-file', 'level',
    'limit-rate', 'load-cookies', 'local-encoding', 'max-redirect', 'method', 'output-document', 'output-file', 'password', 'pinnedpubkey',
    'post-data', 'post-file', 'prefer-family', 'private-key', 'private-key-type', 'progress', 'proxy-password', 'proxy-user', 'quota',
    'read-timeout', 'referer', 'regex-type', 'reject', 'reject-regex', 'rejected-log', 'remote-encoding', 'report-speed', 'restrict-file-names',
    'retry-on-http-error', 'save-cookies', 'secure-protocol', 'start-pos', 'timeout', 'tries', 'use-askpass', 'user', 'user-agent', 'wait',
    'waitretry', 'warc-dedup', 'warc-file', 'warc-header', 'warc-max-size', 'warc-tempdir']);
  const WGET_LONG_FLAG = new Set(['adjust-extension', 'ask-password', 'auth-no-challenge', 'background', 'backup-converted', 'content-disposition',
    'content-on-error', 'continue', 'convert-file-only', 'convert-links', 'debug', 'delete-after', 'follow-ftp', 'force-directories', 'force-html',
    'ftps-clear-data-connection', 'ftps-fallback-to-ftp', 'ftps-implicit', 'ftps-resume-ssl', 'https-only', 'ignore-case', 'ignore-length',
    'inet4-only', 'inet6-only', 'keep-session-cookies', 'mirror', 'no-cache', 'no-check-certificate', 'no-clobber', 'no-config', 'no-cookies',
    'no-directories', 'no-dns-cache', 'no-glob', 'no-host-directories', 'no-hsts', 'no-http-keep-alive', 'no-if-modified-since', 'no-iri',
    'no-netrc', 'no-parent', 'no-passive-ftp', 'no-proxy', 'no-remove-listing', 'no-use-server-timestamps', 'no-verbose', 'no-warc-compression',
    'no-warc-digests', 'no-warc-keep-log', 'page-requisites', 'preserve-permissions', 'protocol-directories', 'quiet', 'random-wait', 'recursive',
    'relative', 'retr-symlinks', 'retry-connrefused', 'retry-on-host-error', 'save-headers', 'server-response', 'show-progress', 'span-hosts',
    'spider', 'strict-comments', 'timestamping', 'trust-server-names', 'unlink', 'verbose', 'version', 'warc-cdx', 'xattr']);
  // (wget's `-n` takes the letters after it: `-nH`, `-nv`, `-np`.)
  const WGET_SHORT_ARG = 'ABDIOPQRTUXaeilotwn';
  const WGET_SHORT_FLAG = '46EFHKLNSVbcdkmpqrvx';
  // Extensions of files, not top-level domains a script names.
  const FILE_EXTS = new Set(['exe', 'dll', 'txt', 'hta', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'zip', 'rar', '7z', 'msi', 'lnk',
    'dat', 'bin', 'log', 'tmp', 'json', 'xml', 'html', 'htm', 'png', 'jpg', 'jpeg', 'gif', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'iso', 'img',
    'cab', 'jar', 'py', 'sh', 'sct', 'cfg', 'ini', 'conf', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'apk', 'dmg', 'pkg', 'deb', 'rpm', 'scr', 'cpl', 'ocx', 'sys',
    'csv', 'md', 'yml', 'yaml', 'pem', 'crt', 'key', 'out', 'so', 'dylib', 'php', 'asp', 'aspx', 'jsp', 'css', 'svg', 'ico', 'mp3', 'mp4', 'wav', 'avi',
    'mov', 'db', 'sqlite', 'bak', 'old', 'lock', 'pid', 'sock', 'vhd', 'vhdx', 'chm', 'reg', 'inf', 'url', 'library', 'cs', 'c', 'h', 'go', 'rs', 'rb', 'pl']);
  const CMD_CHARS = 4096;
  const HOST_ARG = /^((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}([A-Za-z]{2,24}))(?::\d{1,5})?(?:[/?#][^\s"'`<>]{0,2048})?$/;
  const IP_ARG = /^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:[/?#][^\s"'`<>]{0,2048})?$/;

  // An option word of a tool (`w` starts with `-`): 'arg' when its value is
  // the next word, 'ok' when it is whole, null when it is not the tool's.
  function readOption(w, wget) {
    if (w[1] === '-') {
      if (w.length === 2) return null;
      const eq = w.indexOf('=');
      const name = (eq < 0 ? w.slice(2) : w.slice(2, eq)).toLowerCase();
      const ARG = wget ? WGET_LONG_ARG : CURL_LONG_ARG, FLAG = wget ? WGET_LONG_FLAG : CURL_LONG_FLAG;
      if (ARG.has(name)) return eq < 0 ? 'arg' : 'ok';
      if (eq < 0 && (FLAG.has(name) || (name.startsWith('no-') && FLAG.has(name.slice(3))))) return 'ok';
      return null;
    }
    // A cluster of short options: the first that takes a value takes the
    // rest of the word, or the next word.
    const SA = wget ? WGET_SHORT_ARG : CURL_SHORT_ARG, SF = wget ? WGET_SHORT_FLAG : CURL_SHORT_FLAG;
    for (let k = 1; k < w.length; k++) {
      if (SA.includes(w[k])) return k === w.length - 1 ? 'arg' : 'ok';
      if (!SF.includes(w[k])) return null;
    }
    return 'ok';
  }

  function fetchedWithoutScheme(text) {
    const out = [];
    if (typeof text !== 'string' || !/curl|wget/i.test(text)) return out;
    const s = text;
    FETCH_CMD.lastIndex = 0;
    let m;
    while ((m = FETCH_CMD.exec(s)) !== null && out.length < 64) {
      const at = m.index + m[0].length - m[1].length;
      const after = s[m.index + m[0].length];
      const quoted = after === '"' || after === "'" ? after : null;
      const pathed = at > 0 && (s[at - 1] === '\\' || s[at - 1] === '/');
      // (`Curl`, capitalised and on its own, is a word of a sentence.)
      if (!pathed && !quoted && /^[A-Z][a-z]+$/.test(m[1])) continue;
      if (quoted && !pathed) continue;
      if (!atCommand(s, at, quoted)) continue;
      const wget = /^wget/i.test(m[1]);
      let i = m.index + m[0].length + (quoted ? 1 : 0);
      const stop = Math.min(s.length, i + CMD_CHARS);
      let skip = false, n = 0;
      // One word a pass: quoted runs are part of it, quotes gone.
      while (i < stop && n++ < 64) {
        while (i < stop && (s[i] === ' ' || s[i] === '\t')) i++;
        if (i >= stop) break;
        const c0 = s[i];
        if (c0 === '\r' || c0 === '\n' || c0 === '&' || c0 === '|' || c0 === ';' || c0 === ')' || c0 === '<' || c0 === '>') break;
        const start = i;
        let w = '', q = null;
        while (i < stop) {
          const c = s[i];
          if (q) { if (c === q) q = null; else w += c; i++; continue; }
          if (c === '"' || c === "'") { q = c; i++; continue; }
          if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '&' || c === '|' || c === ';' || c === ')' || c === '<' || c === '>') break;
          w += c; i++;
          if (w.length > 2100) break;
        }
        if (skip) { skip = false; continue; }
        if (w.length > 1 && w[0] === '-') {
          if (/^--url$/i.test(w)) continue;   // its value is a URL: read as one below
          const o = readOption(w, wget);
          if (o === null) break;              // an option it does not know
          if (o === 'arg') skip = true;
          continue;
        }
        // A word not known (empty, a variable, a command's output, a
        // placeholder for what is not known) ends the reading.
        if (!w || /[%$!{}\\`\u27E8\u27E9]/.test(w)) break;
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(w)) continue;   // a URL with its scheme: the URL finder's
        if (IP_ARG.test(w)) continue;                       // an address: the address finder's
        const h = HOST_ARG.exec(w);
        if (!h) break;
        if (FILE_EXTS.has(h[2].toLowerCase())) continue;
        out.push({ value: w, host: h[1], offset: start, length: i - start });
      }
      if (FETCH_CMD.lastIndex < i) FETCH_CMD.lastIndex = i;
    }
    return out;
  }

  // ── A product's version, not an address ──────────────────────────────
  //
  // `Chrome/102.0.5005.63` in a User-Agent, `LibreOffice/6.0.7.3` in a
  // document's generator: four numbers after a product's name and a slash
  // are its version. Only the names below, as User-Agent and generator
  // strings write them, compared exactly: any other word before a slash
  // (`DIRECT/198.51.100.23` in a proxy log, `Gateway/…`) leaves an
  // address an address. A real address lost is worse than a version kept.
  const PRODUCTS = new Set([
    // Browsers.
    'Chrome', 'Chromium', 'HeadlessChrome', 'CriOS', 'Edg', 'EdgA', 'EdgiOS', 'Edge', 'OPR', 'OPT', 'Opera', 'OPiOS', 'YaBrowser', 'YaSearchBrowser',
    'Vivaldi', 'SamsungBrowser', 'UCBrowser', 'UCWEB', 'QQBrowser', 'MQQBrowser', 'Maxthon', 'Whale', 'Firefox', 'FxiOS', 'SeaMonkey', 'Thunderbird',
    'PaleMoon', 'Waterfox', 'Iceweasel', 'IceDragon', 'Safari', 'Puffin', 'Silk', 'MiuiBrowser', 'HuaweiBrowser', 'Brave', 'Electron', 'Konqueror',
    'Midori', 'Epiphany', 'Sleipnir', 'Lunascape', 'Comodo_Dragon', 'coc_coc_browser', 'AvastSecureBrowser', 'Yowser', 'MSIE',
    // Engines.
    'AppleWebKit', 'WebKit', 'Gecko', 'Goanna', 'Trident', 'Presto', 'KHTML', 'Blink', 'EdgeHTML',
    // Office suites, as their documents name the program that wrote them.
    'LibreOffice', 'OpenOffice', 'OpenOffice.org', 'NeoOffice', 'StarOffice', 'MicrosoftOffice',
  ]);
  // Does `before`, the text right before a dotted quad, end in one of
  // those names and a slash?
  function isProductVersionBefore(before) {
    const m = /(?:^|[^\w/.:-])([A-Za-z][\w.]{1,31})\/$/.exec(String(before || '').slice(-40));
    return !!m && PRODUCTS.has(m[1]);
  }

  return {
    normalizeUrl,
    fetchedWithoutScheme,
    isProductVersionBefore,
    // Exported for direct unit tests; not part of the public consumer API.
    _normalizeNumericHost,
    _decodeInlineEscapes,
    _decodePercent,
    _splitUrl,
  };
})();

if (typeof window !== 'undefined') {
  window.UrlNormalizeUtil = UrlNormalizeUtil;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { UrlNormalizeUtil };
}
