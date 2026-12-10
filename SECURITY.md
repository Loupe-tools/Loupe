# Security Policy

> - End-user docs: [README.md](README.md)
> - Format / capability reference: [FEATURES.md](FEATURES.md)
> - Build & developer docs: [CONTRIBUTING.md](CONTRIBUTING.md)

---

The sections GitHub shows as the security policy (supported versions, verifying a download, reproducing a build, reporting a vulnerability) are on this page in full. The other areas have a line or two here and their detail on a page under [`wiki/security/`](wiki/README.md).

## Threat Model

[Threat model](wiki/security/threat-model.md): what Loupe guarantees (no network, no server, no code evaluation, sandboxed previews, parser limits) and what it does not protect against. The Node build is a surface of its own, with its own guarantees: [The MCP server (`dist/loupe-mcp.js`)](wiki/security/mcp-server-security.md).

- [What Loupe does **not** protect against](wiki/security/threat-model.md#what-loupe-does-not-protect-against)
- [Untrusted content in exported reports](wiki/security/threat-model.md#untrusted-content-in-exported-reports)
- [The MCP server (`dist/loupe-mcp.js`)](wiki/security/mcp-server-security.md)
- [Persisted user data (IndexedDB)](wiki/security/threat-model.md#persisted-user-data-indexeddb)

## Parser Limits

The caps that bound what a hostile file can cost. `PARSER_LIMITS` is the safety envelope; `RENDER_LIMITS` caps only what is displayed. [Parser limits](wiki/security/parser-limits.md) holds the general limits; the long rows have pages of their own: [Archive and codec limits](wiki/security/archive-and-codec-limits.md), [Installer limits](wiki/security/installer-limits.md), [Limits on what is read from programs](wiki/security/program-reader-limits.md), [Limits of the readers on the page's thread](wiki/security/page-thread-reader-limits.md), [Script evaluator limits](wiki/security/script-evaluator-limits.md).

- [Heap-budget gate (Chromium-only)](wiki/security/parser-limits.md#heap-budget-gate-chromium-only)
- [Limits of the contents scan, the report and the tools](wiki/security/scan-and-tool-limits.md)

## Full Content-Security-Policy

[Full Content-Security-Policy](wiki/security/content-security-policy.md): the page's CSP, directive by directive. It is `default-src 'none'`, and `script-src` lists the SHA-256 of each script element the build emits.

## Supported Versions

Only the **latest release** on the `main` branch (published to GitHub
Pages) receives security fixes. There are no LTS branches.

## Verify Your Download

Every release is signed with [Sigstore](https://www.sigstore.dev/)
keyless signing — short-lived Fulcio certificate issued to the release
workflow's OIDC identity, entry logged in Rekor, no long-lived key
material. Each release ships:

| File | Purpose |
|---|---|
| `loupe.html` | The bundle itself |
| `loupe.html.sha256` | Plain-text SHA-256 for a quick eyeball check |
| `loupe.html.sigstore` | Sigstore bundle (cert + signature + Rekor inclusion proof) |
| `loupe-mcp.js` | The MCP server (Node), built from the same sources in the same run |
| `loupe-mcp.js.sha256` | Plain-text SHA-256 |
| `loupe-mcp.js.sigstore` | Sigstore bundle for the MCP server |
| `loupe.cdx.json` | CycloneDX 1.5 SBOM — every vendored library with SHA-256 pin |
| `loupe.cdx.json.sigstore` | Sigstore bundle for the SBOM |
| `loupe.intoto.jsonl` | SLSA v1.0 build-provenance attestation binding the release bytes to this workflow run |

With [cosign](https://docs.sigstore.dev/cosign/installation/) 3 or newer installed
(the bundles are in the Sigstore bundle v0.3 format; cosign 2.4 and 2.5 read
them with `--new-bundle-format` added, older versions do not):

```bash
cosign verify-blob \
  --bundle loupe.html.sigstore \
  --certificate-identity "https://github.com/Loupe-tools/Loupe/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  loupe.html
```

A successful verification proves the bytes of `loupe.html` were produced
by `.github/workflows/release.yml` in `Loupe-tools/Loupe`. It attests
**provenance**, not that the source is benign.

`loupe-mcp.js` is verified the same way: use `loupe-mcp.js.sigstore` and
`loupe-mcp.js` in the command above. Verify it before you add it to an
assistant's configuration; it is a program you run, not a page you open.

### SLSA build provenance

In addition to the raw Sigstore signature, every release ships a
[SLSA v1.0](https://slsa.dev/spec/v1.0/provenance) build-provenance
attestation (`loupe.intoto.jsonl`) that binds the release bytes to this
repo, the workflow file, the exact commit SHA, the trigger event, and
the runner identity. Issued by `actions/attest-build-provenance` through
the same Sigstore / Fulcio / Rekor infrastructure as the signature.

Verify online with the GitHub CLI:

```bash
gh attestation verify loupe.html --owner Loupe-tools
```

Or fully offline with cosign against the bundled `.intoto.jsonl`:

```bash
cosign verify-blob-attestation \
  --bundle loupe.intoto.jsonl \
  --certificate-identity "https://github.com/Loupe-tools/Loupe/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --type slsaprovenance1 \
  loupe.html
```

The attestation covers `loupe-mcp.js` too: both commands work with it in
place of `loupe.html`.

This is the same provenance signal OpenSSF Scorecard inspects for its
Signed-Releases check, and is additive to the `.sigstore` bundles —
both remain valid and required.

## Reproducible Build

Given the same commit, `python scripts/build.py` emits a byte-identical
`docs/index.html`. The release workflow rebuilds from source on a clean
runner with `SOURCE_DATE_EPOCH` pinned to HEAD's commit-author timestamp,
`TZ=UTC`, and `LC_ALL=C.UTF-8`, then Sigstore-signs the resulting bytes.
`docs/index.html` is not committed to the repository.

To verify a release corresponds to the tagged source:

```sh
git clone https://github.com/Loupe-tools/Loupe && cd Loupe
git checkout v20260420.1402        # the release tag
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD) \
  TZ=UTC LC_ALL=C.UTF-8 \
  python scripts/build.py
sha256sum docs/index.html loupe.html
```

`loupe-mcp.js` is reproduced the same way, with `--node`:

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD) \
  TZ=UTC LC_ALL=C.UTF-8 \
  python scripts/build.py --node
sha256sum dist/loupe-mcp.js loupe-mcp.js
```

Matching hashes means the signed asset corresponds exactly to the
tagged source. Only `LOUPE_VERSION` (the UI's version string) is
time-derived; everything else is a deterministic concatenation in a
fixed order, with JS and CSS comments removed (whitespace kept, so a
stack trace still lines up with `src/`). Identifiers are not renamed.
`build.py` auto-derives `SOURCE_DATE_EPOCH` from HEAD in a
git checkout, so contributors don't need to export it.

Reproducibility proves **source → bytes**, not **source → benign**: it
confirms the signed bundle is what the public tree compiled to, not
that the tree itself is safe. Cross-check the Sigstore signature for
provenance.

The reproducibility guarantee covers `docs/index.html` only.
`scripts/build.py --test-api` produces a separate `docs/index.test.html`
sibling for the Playwright e2e suite — that file embeds the
`window.__loupeTest` test surface defined in `src/app/app-test-api.js`
and is **never** deployed to GitHub Pages, **never** Sigstore-signed,
and **never** a release artefact. A `_check_no_test_api_in_release()`
build gate inside `scripts/build.py` re-reads the just-emitted release
bundle and fails the build if the test-API markers
(`__LOUPE_TEST_API__` or `__loupeTest`) leak into it. See
`tests/README.md` for the full test-build / release-build separation.

## Reporting a Vulnerability

Security reports are handled on a best-effort basis by a single person —
please allow reasonable time for triage.

Report privately via one of:

1. **GitHub Security Advisories (preferred)** →
   [Open a draft advisory](https://github.com/Loupe-tools/Loupe/security/advisories/new)
2. **Email** → `security@loupe.tools` (PGP key below encouraged for
   sensitive reports)

Please include:

- A clear description of the issue and its security impact.
- Steps to reproduce, or a proof-of-concept file if applicable.
- The Loupe version or commit hash you tested against.

Reporters are credited in release notes unless they prefer anonymity.
Coordinated disclosure is appreciated.

### PGP Public Key

Fingerprint: `D8F0 2D60 C620 0F36 81F9 385D 7D97 7413 62BE B570`
```
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEaeIpSBYJKwYBBAHaRw8BAQdAdoz/JXwpuFYGLjbxtxzztKAmQeKVca48
5CVcw9VvVAHNK3NlY3VyaXR5QGxvdXBlLnRvb2xzIDxzZWN1cml0eUBsb3Vw
ZS50b29scz7CwBEEExYKAIMFgmniKUgDCwkHCRB9l3QTYr61cEUUAAAAAAAc
ACBzYWx0QG5vdGF0aW9ucy5vcGVucGdwanMub3JnyLj9VpdXQ+HglRdVlIv8
S2BYnxJWOsRE3B2RLF+CbVMDFQoIBBYAAgECGQECmwMCHgEWIQTY8C1gxiAP
NoH5OF19l3QTYr61cAAAEfABAOcwmZf2BCsrWPIkJt1MxUCiUNmwGUl2gOgT
bgTfraBmAP95wE67+URHPOOwSkMOoxtAzzhv6cgbteW3s1oXqkgSDs44BGni
KUgSCisGAQQBl1UBBQEBB0DrCfs0hafJhkk/JfGS/8nUDKiOr2gezMEVvyvF
J08OfwMBCAfCvgQYFgoAcAWCaeIpSAkQfZd0E2K+tXBFFAAAAAAAHAAgc2Fs
dEBub3RhdGlvbnMub3BlbnBncGpzLm9yZzmMwPOCTte11fi9i8212wUGk9WX
dQBvj9U/P9mcnBXDApsMFiEE2PAtYMYgDzaB+ThdfZd0E2K+tXAAAGroAP0W
LCTQfYKVR/BsSTwCXga1BV1w3RMf1vaMWhB0nJQSRgEA2wjBKwwepSNHlarD
8GHT8gI55JyTOA2ar15Zi1pwMA8=
=2zDT
-----END PGP PUBLIC KEY BLOCK-----
```

## Security Design Decisions

[Security design decisions](wiki/security/security-design-decisions.md): the decisions behind all of the above, each with its rationale.
