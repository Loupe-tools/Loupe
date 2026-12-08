# PDF

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

What Loupe checks in a PDF and how it rates what it finds. A PDF is rated for what it does, not for what ordinary PDFs carry.

- **A rating** is the lowest the verdict can be once the thing is found. A YARA rule, a decoded layer or a file inside can raise it further.
- **Listed** means shown as a row that does not change the verdict.
- **Attachments** open in place. Each is also analysed in the background and gets its own verdict, and the PDF is rated at least as high as its worst one.
- **QR codes** on the pages are decoded: see [Scripts, Java, web & images](scripts-java-web-images.md).
- What every file gets (the verdict, files inside files, deobfuscation, YARA rules, damaged files) is on [Cross-cutting](cross-cutting-analysis.md).

## Actions

Loupe follows every action to what triggers it:

- **Without a click:** the document's open and close actions, a page's or an annotation's open, show and close triggers, document-level scripts.
- **On a click:** links, buttons, form fields.

| What is found | Rating |
|---|---|
| A launch of a program, a script or a command line | Critical |
| A launch of, or a jump to, a document on another host or a file share | High |
| An attachment named as a program or a script | High |
| A launch of a local document | High without a click, medium on a click |
| A URL opened or a form sent without a click | High |
| Form data loaded from a file share | High without a click, medium on a click |
| A form sent to a file share on a click | Medium |
| A form with a password-like field (`password`, `pin`, `ssn`, `cvv`) sent to another host | Medium |
| A link to a file share, or a `javascript:` or `data:` link | Medium |
| A Flash or 3D annotation | Medium |

## JavaScript

Loupe first reads each script back as plain code: comments dropped, escapes decoded, split strings joined, text handed to `eval` read as code. A disguised call is then rated as the call it is.

| What the script does | Without a click | On a click |
|---|---|---|
| Uses a call or a shape from known Reader exploits (`util.printf` with an overlong format, `Collab.getIcon`, heap sprays, `eval` of decoded text) | High; critical for two of the calls, or for a call with a shape or with hidden code | The same |
| Launches an attachment | High; critical when it is a program or a script | The same |
| Opens a URL, sends the form or mail, or runs text it reads from elsewhere in the document | High | Listed |
| Hides what it calls (`eval` under another name, computed member names) | High | Medium |
| Reaches past the document: saves or reads files, reads the user's identity, runs `eval` | Medium | Listed |
| Names a URL, or calls something ordinary form code does not | Medium | Listed |
| Cannot be read | Analysis incomplete, medium | Listed |

- Scripts in XFA forms are rated the same way, by the event that runs them. An XFA form that sends itself as it opens is high.
- The **PDF JavaScript** section of the sidebar shows every script with what triggers it and its size.

## What is listed, not rated

Links, ordinary form scripts, other attachments, XFA forms, scanned-page compression (JBIG2, CCITT), object streams, and encryption or permission flags that only restrict printing or copying. A view action on open (go to page 1, fit width) is not rated either.

## What Loupe reads

- Objects in compressed object streams and behind stream filters, so actions and scripts hidden there are followed.
- A file encrypted with no password to open: it is read decrypted.

| What cannot be read | Rating |
|---|---|
| A PDF that needs a password to open: its pages, scripts and attachments | Analysis incomplete, medium |
| Object streams that neither of Loupe's PDF readers could open, or a file past the reader's limits | Analysis incomplete, medium |
| The target of an action that runs without a click | Medium |
| An attachment whose bytes Loupe cannot get, such as one in a PDF that needs a password | Its row says "not analysed" |

## What YARA scans

Much of a PDF is stored compressed, where a rule cannot match it. YARA scans the file's bytes, then the unpacked object streams and every extracted script.

## Limits

Loupe caps the size of a PDF it opens, the object-stream text it hands to YARA, and the number and size of the attachments it analyses in the background: see [Parser limits](../security/parser-limits.md) and the [contents scan's limits](../security/scan-and-tool-limits.md#contents-scan).
