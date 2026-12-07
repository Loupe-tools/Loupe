# Full Content-Security-Policy

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

The HTML bundle ships a single CSP `<meta http-equiv>` tag emitted by
`scripts/build.py` (directives in `scripts/build/csp.py`). That meta tag
is the authoritative source; the table below documents every directive at
a glance.

```
default-src 'none';
style-src 'unsafe-inline';
script-src 'sha256-…' 'sha256-…' …;   (one per script element of the page)
img-src data: blob:;
frame-src blob:;
worker-src blob:;
form-action 'none';
base-uri 'none';
object-src 'none';
```

| Directive | Value | Purpose |
|---|---|---|
| `default-src` | `'none'` | Deny every fetch class by default — network, fonts, media, manifests, workers, connect — so anything not explicitly re-enabled below is blocked. |
| `style-src` | `'unsafe-inline'` | Permit the single inline `<style>` block the build emits. No `url(http://…)` can load because `default-src 'none'` still denies stylesheet-resource fetches. |
| `script-src` | `'sha256-…'` for each `<script>` element | Permit exactly the page's own inline scripts and nothing else. The build computes the SHA-256 of the text of every `<script>` element it emits, run at load or not: the theme bootstrap in `<head>`, the early drop-capture script, the app blocks, the classic vendor scripts, and the four `text/plain` lazy slots (SheetJS, pdf.js, its worker, highlight.js), whose text `LoupeLazy.ensure()` copies unchanged into a new inline script on first use (16 elements). There is no `'unsafe-inline'`: markup that reaches the page some other way cannot run script — an inline event handler (`<img onerror>`), a `javascript:` URL, a script element with any other text, an `srcdoc` frame (it inherits this policy) are all refused, and the browser reports a violation. Hashes are of the text as the HTML parser leaves it (line endings normalised); the build refuses a block the tokenizer would end anywhere but at its own `</script>`. The `csp-script-hash` gate (`scripts/build/gates/csp_script_hash.py`, run by `build.py` on each page it writes and by `python make.py`) reads the built page back, recomputes every hash, and fails when one is missing, when a listed hash belongs to no element, or when anything but a hash (`'unsafe-inline'`, `'unsafe-eval'`, `'strict-dynamic'`, a nonce, a scheme, a host) is in `script-src`. `src=` loads stay denied. |
| `img-src` | `data: blob:` | Allow `data:` URIs (inline icons, canvas exports) and `blob:` URIs (previews from uploaded files). No `http(s):` sources. |
| `frame-src` | `blob:` | Permit the HTML / SVG sandboxed-preview iframes, sourced from `blob:` URLs created at runtime. No remote frames. |
| `worker-src` | `blob:` | Permit workers spawned from `blob:` URLs — both vendored libraries (`pdf.js`) and the in-tree `src/workers/*.worker.js` modules. Workers run in `WorkerGlobalScope` and inherit the host CSP, so `default-src 'none'` continues to deny network access from inside a worker. See [CONTRIBUTING.md § Worker subsystem](../dev/workers-and-yara.md#worker-subsystem) for the spawn protocol, `postMessage` shapes, and timeout / preemption behaviour. |
| `form-action` | `'none'` | Block any `<form action>` submission, including same-origin, to prevent untrusted content from exfiltrating via form POST. |
| `base-uri` | `'none'` | Block `<base href>` injection so untrusted HTML cannot re-root relative URLs in the host document. |
| `object-src` | `'none'` | Block `<object>` / `<embed>` / `<applet>` — legacy plugin hosts with their own security histories. |

`frame-ancestors` is not in the list: a browser ignores it in a policy
delivered by `<meta>`, so it could only be set by a server's header.

Workers spawned from `blob:` URLs inherit this policy: `importScripts` of a
`blob:` or `data:` URL is refused, so each worker is one script.

Any change to any directive is a **security-relevant default** under
[CONTRIBUTING.md § Security-relevant default](../dev/adding-things.md#security-relevant-default-csp--parser-limits--sandbox-flags):
the change must update both `scripts/build/csp.py` and the table above in a
single commit.
