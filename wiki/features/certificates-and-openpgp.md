# Crypto

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe shows for an X.509 certificate, a PKCS#12 container or an OpenPGP key, and what it flags. A certificate or a key file is not hostile by itself: the flags are about certificates and keys that are exposed, weak, self-signed or out of date.

Each section gives the [severity](glossary.md) of its flags and how they make the [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about), which a YARA rule can raise further.

## X.509 certificates

A PEM or DER file. A PEM file can hold several certificates and keys, and each gets its own block.

- **A certificate** shows its subject, issuer, serial number, validity, public key, signature algorithm, SHA-1 and SHA-256 fingerprints, and extensions.
- **A key or another PEM block** shows its type, its size and a hex preview.
- **[Indicators](ioc-extraction.md):** the host names, IP addresses, email addresses and URLs in the Subject Alternative Name (SAN), the revocation-list (CRL) and issuer (AIA) URLs, and a subject name that is a host name. Fingerprints are not indicators.

| What is flagged | Severity |
|---|---|
| A private key in a PEM file | `high` |
| A private key that the PEM file labels `ENCRYPTED PRIVATE KEY` | `medium` |
| An MD5 signature | `high` |
| A SHA-1 signature with RSA | `medium` |
| An RSA key under 1,024 bits | `high` |
| An RSA key under 2,048 bits, or an elliptic-curve key under 256 bits | `medium` |
| A self-signed certificate that is not a CA | `medium` |
| The same, valid for more than 3,650 days | `medium` |
| A certificate that is not valid yet | `medium` |
| An expired certificate | `low` |
| No SAN on a version 3 certificate that is not a CA | `low` |

A weak signature on a self-signed CA is `low`: nobody checks a root's own signature.

The verdict counts kinds of flag, not rows. There are four kinds: a private key, self-signing, validity dates, and weak cryptography (signature or key).

| Verdict | When |
|---|---|
| `low` | No flag above `low`, or `medium` flags of one kind |
| `medium` | `medium` flags of two kinds, or `high` flags of one kind |
| `high` | `high` flags of two kinds: a private key beside an MD5 signature or an RSA key under 1,024 bits |

## PKCS#12 containers

A `.p12` or `.pfx` file keeps certificates and private keys under a password. Loupe does not decrypt it, so what it holds is not read or checked.

- **Shown:** the format version, the file size and the MAC algorithm.
- **Flagged:** nothing. An `info` row notes that the file may hold private keys, and the analysis says its certificates and keys were not read.

## OpenPGP keys

ASCII-armored or binary OpenPGP data (RFC 4880 and RFC 9580), public or secret.

- **A key or subkey** shows its version, algorithm, key size or curve, dates, fingerprint and key ID, and what it is for.
- **A secret key** shows whether a passphrase protects it, and with which cipher.
- **A User ID** shows its name, email address, comment and signing date.
- **An armored block** shows whether its CRC-24 checksum matches.
- **Every file** lists its packets. A file that holds only a signature or a message shows nothing else.
- **Indicators:** the email address of each User ID. Fingerprints and key IDs are not indicators.

| What is flagged | Severity | Points |
|---|---|---|
| A secret key or subkey with no passphrase | `critical` | 60 |
| A passphrase-protected secret key or subkey | `medium` | 15 |
| An RSA, DSA or Elgamal key under 1,024 bits | `high` | 30 |
| An RSA, DSA or Elgamal key under 2,048 bits | `medium` | 15 |
| An Elgamal key that both signs and encrypts | `medium` | 10 |
| A version 3 key | `medium` | 15 |
| A revoked key | `medium` | 10 |
| An armored block whose checksum does not match | `medium` | 10 |
| An expired key | `low` | 5 |
| A key over 10 years old with no expiry date | `low` | 3 |
| SHA-1 as the first preferred hash | `low` | 5 |

The verdict adds up the points of every flag in the file: 10 make it `medium`, 30 `high` and 50 `critical`. So an expired key that prefers SHA-1 is `medium`, and a passphrase-protected secret key with a secret subkey is `high`.

## What Loupe does not do

- **Verify a signature**, on a certificate or on an OpenPGP key. Self-signed means that the issuer and the subject have the same name.
- **Decrypt** a PKCS#12 container, a private key or an OpenPGP secret key.
- **Look for a private key in a DER file.** Only the blocks of a PEM file are checked for keys.
- **Read a PEM block that has header lines.** A private key with a `Proc-Type: 4,ENCRYPTED` header is skipped: only a YARA rule flags it, as `medium`.
