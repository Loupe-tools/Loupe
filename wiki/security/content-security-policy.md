# Full Content-Security-Policy

[Loupe wiki](../README.md) › [SECURITY.md](../../SECURITY.md)

Loupe's Content-Security-Policy (CSP) tells the browser what the page may load and run. It allows nothing to be loaded from the network or posted to it, so the browser, not only Loupe's code, keeps the promise that nothing is uploaded. [Threat Model](threat-model.md) has the guarantees that rest on it.

## The policy

The build writes one `<meta http-equiv="Content-Security-Policy">` tag near the top of the page, before any script. The policy is a single line there. Here it is with a directive per line and the hashes shortened:

```text
default-src 'none';
style-src 'unsafe-inline';
script-src 'sha256-…' 'sha256-…' …;
img-src data: blob:;
frame-src blob:;
worker-src blob:;
form-action 'none';
base-uri 'none';
object-src 'none';
```

## What each directive does

| Directive | Value | Allows | Refuses |
|---|---|---|---|
| `default-src` | `'none'` | Nothing | Every kind of load no other row allows: `fetch`, XHR, WebSocket, fonts, media |
| `style-src` | `'unsafe-inline'` | Inline styles: `<style>` blocks and `style` attributes | A stylesheet from a URL |
| `script-src` | One `'sha256-…'` per script element | A script whose text has one of those hashes | Every other script: inline handlers, `javascript:` URLs, script files, `eval` |
| `img-src` | `data: blob:` | Images the page holds itself: icons, pictures inside a document, an opened image file | An image from the network |
| `frame-src` | `blob:` | A frame that shows a `blob:` URL | A frame from the network |
| `worker-src` | `blob:` | A worker started from a `blob:` URL, which is how Loupe starts its own | A worker script from any other URL |
| `form-action` | `'none'` | Nothing | Submitting a form, so text from a file cannot be posted anywhere |
| `base-uri` | `'none'` | Nothing | A `<base>` tag that would change where the page's relative URLs point |
| `object-src` | `'none'` | Nothing | `<object>` and `<embed>` content |

- A style may name an image or a font, but loading it is still up to `img-src` and `default-src`.
- A worker inherits this policy: it cannot reach the network or load a second script.
- Loupe itself frames no `blob:` URL. Its previews get their content another way, [below](#what-the-sandbox-preview-adds).
- A link you click is outside the policy, which governs what the page loads and not where you go ([What Loupe does not protect against](threat-model.md#what-loupe-does-not-protect-against)).
- `frame-ancestors` is not listed. A browser ignores it in a policy that comes from a `<meta>` tag, so only a server's header could set it.

## How the script hashes are made and checked

`script-src` has no `'unsafe-inline'`. A script runs only when the SHA-256 of its text is on the list, so markup from a file that reaches the page cannot run as script.

```mermaid
flowchart LR
  build["Build<br/>hashes each script"] --> page["Page<br/>lists the hashes"]
  page --> gate["Gate<br/>recomputes each hash"]
  page --> browser["Browser<br/>runs listed scripts only"]
```

The build makes the list (`scripts/build/csp.py`):

- Every `<script>` element it writes gets a hash. That includes the four `text/plain` slots that hold SheetJS, pdf.js, its worker and highlight.js; `LoupeLazy.ensure()` copies a slot's text unchanged into a script on first use.
- A hash covers the element's text as the browser's HTML parser reads it.
- The build refuses a script whose text would end its element early, or never end it.
- Nothing changes a script's text after it is hashed.

The `csp-script-hash` gate (`scripts/build/gates/csp_script_hash.py`) reads the built page back and recomputes every hash. `build.py` runs it on each page it writes, and `python make.py csp-script-hash` runs it alone. It fails when:

- a script element's hash is not listed, or a listed hash belongs to no element;
- `script-src` holds anything but hashes: `'unsafe-inline'`, `'unsafe-eval'`, `'strict-dynamic'`, a nonce, a scheme or a host;
- `script-src-elem` or `script-src-attr` is there to override it;
- the CSP tag is missing, doubled, or comes after a script element;
- a script element loads a file (`src=`) or never ends.

## What the sandbox preview adds

HTML and SVG from a file are drawn in a sandbox preview, a frame of its own. Loupe hands the frame its content directly (`srcdoc`), so the frame loads no URL.

- The page's policy applies inside the frame too: a script in the file matches no hash and does not run.
- The frame has a stricter policy of its own. It allows no script at all, and no image but a `data:` URL.
- The frame's `sandbox` attribute withholds script as well.

[How a preview is sandboxed](threat-model.md#how-a-preview-is-sandboxed) has the frame's policy and its `sandbox` attribute in full.

## Changing the policy

A change to any directive is a [security-relevant default](../dev/adding-things.md#security-relevant-default-csp--parser-limits--sandbox-flags). Update `PAGE_CSP_DIRECTIVES` in `scripts/build/csp.py` and the table on this page in the same commit.
