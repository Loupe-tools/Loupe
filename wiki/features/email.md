# Email

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe checks in an `.eml` or an Outlook `.msg` message, and how it rates what it finds. Both get the same header, sender and body checks.

- **A rating** is the lowest the verdict can be once the thing is found. A YARA rule, a decoded layer or a file inside can raise it further.
- **Attachments** open in place. Each is also analysed in the background and gets its own verdict, and the message is rated at least as high as its worst one.
- **QR codes** in the image attachments of an `.eml` are decoded: see [Scripts, Java, web & images](scripts-java-web-images.md).
- What every file gets (the verdict, files inside files, deobfuscation, YARA rules, damaged files) is on [Cross-cutting](cross-cutting-analysis.md).

## What Loupe shows

- The headers, the body and the attachments.
- Links in an HTML body are not clickable.
- The body of a `.msg` is recovered from compressed RTF when that is its only copy.
- URLs, addresses and the IP addresses in `Received` headers become indicators.

## What is rated

| What is found | Rating |
|---|---|
| An attachment named as a program or a script | High |
| In a `.msg`, an attachment named as a disk image, a Java archive or a OneNote file | High |
| A text-direction override character in the subject, or in the name of an `.eml` attachment (it can hide the real extension) | High |
| A display name with a role (CEO, payroll, support) on a free mail address | High |
| A display name with a known brand (PayPal, Microsoft, a bank) that the sender's domain does not match | High |
| A display name that holds a domain other than the sender's | Medium |
| Reply-To differs from From | Medium; high when the message has a URL |
| An SPF, DKIM or DMARC result of fail or none | Medium; high when all three fail or are none, and the message has a URL |
| The Return-Path domain differs from the From domain | Medium |
| A reply that passed through two mail servers or fewer (possible thread hijack) | Medium |
| A tracking pixel: a remote 1×1 image | Medium |
| In a `.msg`, an attachment named as a document, an archive or a web page | Medium |

## What YARA scans

For an Outlook `.msg`, YARA scans the file's bytes, then the headers and bodies as text.

## Limits

Loupe caps the size of a message it opens, and the number and size of the attachments it analyses in the background: see [Parser limits](../security/parser-limits.md) and the [contents scan's limits](../security/scan-and-tool-limits.md#contents-scan).
