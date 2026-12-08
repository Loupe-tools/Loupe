# Crypto

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe shows for an X.509 certificate, a PKCS#12 container or an OpenPGP key, and what it flags. A certificate or a key file is not hostile by itself: the flags are about certificates and keys that are exposed, weak, self-signed or out of date.

- Each flag is a row with a [severity](glossary.md), given in the tables below.
- The [verdict](cross-cutting-analysis.md#how-a-verdict-comes-about) weighs the flags together, as each section says. A YARA rule can raise it further.
- Loupe only reads these files: see [What Loupe does not do](#what-loupe-does-not-do).

## X.509 certificates

A PEM or DER file. A PEM file can hold several certificates and keys, and each gets its own block.

| Shown | Detail |
|---|---|
| Names | Subject, issuer and serial number |
| Validity | Both dates, and whether the certificate is valid, expired or not yet valid |
| Public key | Algorithm, key size and curve |
| Signature | Its algorithm |
| Fingerprints | SHA-1 and SHA-256 |
| Extensions | Subject Alternative Name (SAN), Key Usage, Extended Key Usage, Basic Constraints, the key identifiers, CRL Distribution Points, Authority Information Access (AIA), Certificate Policies; any other as hex |
| A key or another PEM block | Its type, its size and a hex preview |

These become [indicators](ioc-extraction.md): the host names, IP addresses, email addresses and URLs in the SAN, the CRL and AIA URLs, and a subject name that is a host name.

| What is flagged | Severity |
|---|---|
| A private key in a PEM file | `high` |
| A private key that the PEM file labels `ENCRYPTED PRIVATE KEY` | `medium` |
| An MD5 or MD2 signature | `high` |
| A SHA-1 signature | `medium` |
| An RSA key under 1,024 bits | `high` |
| An RSA key under 2,048 bits, or an elliptic-curve key under 256 bits | `medium` |
| A self-signed certificate that is not a CA | `medium` |
| A self-signed certificate, not a CA, that is valid for more than 10 years | `medium` |
| A certificate that is not valid yet | `medium` |
| An expired certificate | `low` |
| No SAN on a version 3 certificate that is not a CA | `low` |

A weak signature on a self-signed CA is `low`: nobody checks a root's own signature.

The verdict counts kinds of flag, not rows. There are four kinds: a private key, self-signing, validity dates, and weak cryptography (signature or key).

| Verdict | When |
|---|---|
| `low` | No flag above `low`, or `medium` flags of one kind |
| `medium` | `medium` flags of two kinds, or `high` flags of one kind |
| `high` | `high` flags of two kinds: a private key not labelled as encrypted, beside an MD5 or MD2 signature or an RSA key under 1,024 bits |

## PKCS#12 containers

A `.p12` or `.pfx` file keeps certificates and private keys under a password. Loupe does not decrypt it, so what it holds is not read or checked.

- **Shown:** the format version, the file size and the MAC algorithm.
- **Flagged:** nothing. An `info` row notes that the file may hold private keys, and it does not change the verdict.

## OpenPGP keys

ASCII-armored or binary OpenPGP data (RFC 4880 and RFC 9580), public or secret.

| Shown | Detail |
|---|---|
| Each armored block | Its type, its `Version` and `Comment` headers, and whether its CRC-24 checksum matches |
| Each key and subkey | Version, algorithm, key size or curve, creation and expiry dates, fingerprint, key ID |
| What a key is for | Certify, sign, encrypt, authenticate; its preferred hashes and ciphers |
| A secret key | Whether a passphrase protects it, and with which cipher |
| User IDs | Name, email address, comment and signing date |
| Packets | Every packet in the file, with its offset, type and length |

- A file that holds only a signature or a message shows its packets and nothing else.
- The email address of each User ID becomes an indicator.

| What is flagged | Severity |
|---|---|
| A secret key or subkey with no passphrase | `critical` |
| A passphrase-protected secret key or subkey | `medium` |
| An RSA, DSA or Elgamal key under 1,024 bits | `high` |
| An RSA, DSA or Elgamal key under 2,048 bits | `medium` |
| An Elgamal key that both signs and encrypts | `medium` |
| A version 3 key | `medium` |
| A revoked key | `medium` |
| An armored block whose checksum does not match | `medium` |
| An expired key | `low` |
| A key over 10 years old with no expiry date | `low` |
| SHA-1 as the first preferred hash | `low` |

The verdict adds the flags up, once for every key and subkey a flag applies to:

- A secret key with no passphrase makes the file `critical`.
- A key under 1,024 bits makes it at least `high`.
- One `medium` flag is enough for `medium`, and two or three reach `high`. A passphrase-protected secret key with one secret subkey is `high`.

## What Loupe does not do

- **Verify a signature**, on a certificate or on an OpenPGP key. Self-signed means that the issuer and the subject have the same name.
- **Decrypt anything**: a PKCS#12 container, a passphrase-protected private key, an OpenPGP secret key.
- **Look for a private key in a DER file.** Only the blocks of a PEM file are checked for keys.
