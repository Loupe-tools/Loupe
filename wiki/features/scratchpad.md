# ✏️ Scratchpad

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

The scratchpad is where you decode a script by hand when Loupe's [automatic deobfuscation](deobfuscation.md) stops short. Text or bytes go in, you apply steps in order, and each step shows its output. It never runs the script.

```mermaid
flowchart TD
  In["Input<br/>text or bytes"]
  In --> S1["Step 1<br/>From Base64"]
  S1 -- "bytes" --> S2["Step 2<br/>Text from UTF-16"]
  S2 -- "text you can edit" --> S3["Step 3<br/>Remove characters"]
  S3 -- "text" --> A["Open in analyser"]
```

## Getting text in

| Where | What goes in |
|---|---|
| **Open ▾ → Scratchpad** | Nothing yet: paste or type, or **Load a file** as the input |
| The **Scratchpad** chip next to **🔍 Decode selection** | The text you selected in a viewer |
| **Scratchpad** in the bar above the file | The whole file, as bytes |
| **Scratchpad** on a card of the **Deobfuscation** section | That decoded layer |
| **Scratchpad** on the **🧩 Deobfuscated Script** card | The stitched script |
| **Scratchpad** on a macro module | That module's code |

Each scratchpad is a workspace entry of its own, named after where its text came from (`Scratchpad · selection of script.ps1`), with a link back to that file.

## Steps

1. Press **Add step** (<kbd>Alt</kbd>+<kbd>N</kbd>) and type to filter the list. The step goes after the current one.
2. Set its parameters on its card. The chain runs again from that step after a short pause.
3. Read its output: text, or a hex dump when the result is bytes.

Each step is a card:

| Part | What it is for |
|---|---|
| On/off switch | An off step passes its input on |
| Move up, move down, remove | Reorder the chain or drop the step |
| Output | The result. The button at its top right makes it fill the column. |
| Foot | What the step did and how large the result is, or why it failed |
| **Copy**, **Download**, **Open in analyser** | Take the output out |

When a step cannot give a result:

- **A required field is empty** (a key, a pattern, an IV): the field is outlined and the foot says what the step needs. The step is not marked as failed.
- **A step failed or is unfinished**: the steps after it wait.
- **A step that waits or is running again** keeps its last output on screen, dimmed and read-only. It cannot be copied, saved or opened as if it were current.

## Editing by hand

- **Type into any text output.** The edit is kept on that step, and the steps after it run on the edited text.
- The card says **edited by hand**, with **Undo** (the last edit) and **Revert** (all of them).
- If an earlier step changes, the edit finds its place again by the text it changed. If that text is gone, the step says so.

To decode part of an output where it stands, select it. The card's foot then offers:

| Button | What it adds |
|---|---|
| **Base64**, **Hex**, **Char codes**, **Unescape**, **URL**, **Reverse**, **Fold +** | That decode, as a step that works on the selection |
| **Decode with…** (<kbd>Alt</kbd>+<kbd>D</kbd>) | Any operation, as a step that works on the selection |
| **Keep only this** | A step whose output is the selection alone |

A decode added this way puts what the selection decodes to in its place and leaves the rest of the text alone. That is how you peel a blob in the middle of a line, or a run such as `"…" + [char]0x41 + …`.

## Undo and keys

**Undo** and **Redo** in the toolbar take back any change to the steps: add, remove, move, on/off, a parameter, a hand edit, Auto. Their tooltips name the change.

| Keys | What they do |
|---|---|
| <kbd>Alt</kbd>+<kbd>N</kbd>, <kbd>A</kbd>, <kbd>O</kbd>, <kbd>D</kbd> | Add a step, Auto, Open in analyser, decode the selection |
| <kbd>Alt</kbd>+<kbd>↑</kbd> / <kbd>↓</kbd>, or <kbd>↑</kbd> / <kbd>↓</kbd> on a step | The step before or after |
| <kbd>Alt</kbd>+<kbd>Shift</kbd>+<kbd>↑</kbd> / <kbd>↓</kbd> | Move the step |
| <kbd>Alt</kbd>+<kbd>Backspace</kbd>, or <kbd>Delete</kbd> on a step | Remove the step |
| <kbd>Enter</kbd> on a step | Into its fields, or back to the one <kbd>Esc</kbd> left |
| <kbd>Esc</kbd> | Close the step list, or leave a field for its step |
| <kbd>Ctrl</kbd>+<kbd>Z</kbd>; <kbd>Ctrl</kbd>+<kbd>Y</kbd> or <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>Z</kbd> | Undo; redo |

- **In a text field** <kbd>Backspace</kbd>, the arrows and <kbd>Ctrl</kbd>+<kbd>Z</kbd> are the field's own. Press <kbd>Esc</kbd> first.
- **Anywhere else in the scratchpad**, a read-only output or a list too, <kbd>Ctrl</kbd>+<kbd>Z</kbd> is the scratchpad's. With nothing to undo, the status line says so.
- **On a Mac** use <kbd>Option</kbd> for <kbd>Alt</kbd> and <kbd>Cmd</kbd> for <kbd>Ctrl</kbd>. In a text field the <kbd>Option</kbd> letters type characters, so they are not shortcuts there.
- **Text typed into the input** is undone in the input itself. An input replaced whole (**Load a file**, a paste on the page) comes back with **Undo**.
- **The history** keeps the last 100 changes within a memory budget ([limits](../security/scan-and-tool-limits.md#scratchpad)). A change too large for it says so: it cannot be undone.
- **A change or a redo past the memory budget** makes the oldest changes go, and says how many can no longer be undone.
- **A step brought back by Undo** keeps the height it was given.
- **An undo never costs an older change.** When its redo does not fit beside them, the redo goes, and the undo says so and names any later changes that go with it. A redo too large to undo works the same way.
- **A change that changes nothing** (a field's own undo putting back the value it has, the same file loaded again) adds no entry, and **Redo** keeps what it had.
- **The browser's own undo** is left to a text field. From anywhere else, a dialog or menu too, it never reaches the scratchpad's fields.
- **Settings → Help** lists the keys too.

## Auto

**Auto** (<kbd>Alt</kbd>+<kbd>A</kbd>) runs Loupe's own decoders on the current output and lays what they find down as ordinary steps. In the table, a span is a stretch of encoded or obfuscated text.

| The decoders find | Steps laid down |
|---|---|
| A VBScript / VBA, JScript, PowerShell or cmd.exe script that Loupe's evaluator resolves | One **Loupe: … deobfuscation** step for that language. It writes the script back with each layer's code in its place. |
| One encoded span | A step for each of its layers, on the span alone: for example **From Base64**, **Text from UTF-16**, **Decompress (inflate / gzip)**, **XOR with a key** (the key the decoders found) |
| A script inside that span that the evaluator resolves (a JScript in hex of gzip) | The span's steps, then that language's **Loupe: … deobfuscation** step; Auto stops there |
| Several spans side by side | One **Loupe: decode every span in place** step |
| A layer no step reproduces | A **Fixed result** step that holds what the decoders produced |

Press **Auto** again on the new output to go further.

## Beside the output

Next to the current step's output:

- **Indicators** in it: URLs, IP addresses, domains, e-mail addresses and paths. Click one to copy it.
- **Looks like**: what the output appears to be (Base64, hex, compressed data, text under a one-byte XOR, the script's language and more), with the step that reads it. Click one to use it.

## Out to the analyser

**Open in analyser** (<kbd>Alt</kbd>+<kbd>O</kbd>) on any step loads its output as a file, named like `scratchpad-step3.bin` or `.txt`.

- The file is detected by its bytes, so a decoded PE opens as a PE.
- It is analysed like any file: indicators, YARA matches, the report and **Summarize**.
- The scratchpad stays behind it in the breadcrumb. Click it to come back to the chain as it was.

## Operations

### Encoding

| Operation | What it reads or writes |
|---|---|
| **From Base64**, **To Base64** | Standard or URL-safe. Whitespace and missing padding are fine. |
| **From hex**, **To hex** | `4142`, `41 42`, `\x41`, `0x41,`, `%41`. **From hex** also reads `&#x41;` and byte arrays. |
| **From Base32** | Standard or extended hex alphabet |
| **From Base58** | Bitcoin, Flickr or Ripple alphabet. The input's length is limited. |
| **From Base85** | Ascii85 or Z85 |
| **From PowerShell -EncodedCommand**, **To PowerShell -EncodedCommand** | Base64 of UTF-16LE text, in one step |
| **Text from UTF-16**, **Text to UTF-16** | Little-endian or big-endian |
| **Text from bytes** | UTF-8, or one character per byte |
| **URL-decode**, **URL-encode** | `%41`. **URL-decode** also reads `%u0041`. |
| **HTML entities to text** | `&#65;`, `&#x41;`, `&amp;` |
| **Character codes to text** | `Chr(65)`, `ChrW(&H41)`, `[char]65`, `String.fromCharCode(72,105)`, `chr(65)`, AppleScript `ASCII character`, bare lists |
| **Unescape string** | `\x41`, `\u0041`, `\u{…}`, octal, `%u0041` |

**Character codes to text** also folds constant arithmetic, such as `Chr(100 + 4)` or `[char](0x4A -bxor 3)`.

### Text

| Operation | What it does |
|---|---|
| **Fold string concatenation** | Joins `"a" + "b"` (JavaScript, PowerShell, Python), `"a" & "b"` (VBScript) and `'a' . 'b'` (PHP). A string that interpolates a variable is left alone. |
| **Unwrap a call** | Turns `StrReverse("…")` into `"…"`, once you have decoded its argument in place |
| **Find and replace** | Text or a regular expression |
| **Remove characters** | cmd.exe carets, PowerShell backticks, or a set you give |
| **Split and join** | Splits on one separator, joins with another |
| **Reverse** | Characters, lines or bytes |
| **ROT13 / Caesar / ROT47** | ROT13, a Caesar shift you choose, or ROT47 |
| **Change case** | Lower or upper case |
| **Trim / strip whitespace** | Trims the ends or every line, collapses runs of spaces, or removes all whitespace or empty lines |
| **Take a slice / lines** | A range of lines, characters or bytes |
| **Extract** | Base64 runs, hex runs, quoted strings, URLs, all indicators, or what a regular expression matches |

### Crypto

| Operation | What it does |
|---|---|
| **XOR with a key** | A repeating key, given as text, hex, Base64 or decimal |
| **XOR brute force** | Tries every one-byte key, and keys up to 16 bytes, ranked by how much the result reads as text. Pick one to make it a plain XOR step. |
| **RC4** | Decrypts with the key you give |
| **AES decrypt** | CBC, ECB, CTR or GCM. CBC with no IV reads the first 16 bytes as the IV. GCM checks the tag in the last 16 bytes. |

### Compression

| Operation | What it does |
|---|---|
| **Decompress (inflate / gzip)** | zlib, gzip (PowerShell `GZipStream`) or raw deflate (`DeflateStream`), or Auto by the first bytes |
| **From PowerShell compressed Base64** | Base64, decompress, then text, in one step |

### Loupe

| Operation | What it does |
|---|---|
| **Loupe: … deobfuscation** | Loupe's own deobfuscator for cmd.exe, PowerShell, JavaScript / JScript, VBScript / VBA, Bash, Python, PHP or AppleScript. It replaces every span it resolves by what it resolves to. |
| **Loupe: decode every span in place** | The whole decoder pass: every span is replaced by what it decodes to |

What these resolve is on [Deobfuscation](deobfuscation.md).

## What it never does

- **It never runs the script.** Every operation is a fixed transformation of text or bytes.
- **It never stores your work.** The steps and their text live in memory with the workspace entry. They go when the entry is removed or the page is closed; nothing is written to browser storage.

## Limits

- **Regular expressions** go through the same guard as the Timeline's. A pattern with a repeated group that repeats is refused, not run on hostile text.
- **A very long output** shows only its start, read-only. Steps, **Copy**, **Download** and **Open in analyser** still use all of it; take a slice to edit by hand.
- **A step that would produce too much** fails instead: see the [scratchpad's limits](../security/scan-and-tool-limits.md#scratchpad).
