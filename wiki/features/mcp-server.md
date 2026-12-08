# 🤖 MCP server for AI assistants

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

`loupe-mcp.js` runs Loupe as a local [Model Context Protocol](https://modelcontextprotocol.io) server, so that an AI assistant can analyse a file and read its report piece by piece. It is one Node file with no dependencies and no network.

```mermaid
flowchart LR
  A["AI assistant"] -- "a path" --> O["loupe_open<br/>verdict, reasons,<br/>tree with ids"]
  O -- "an id" --> R["loupe_artifact<br/>one artifact"]
  O --> I["loupe_indicators<br/>what to block"]
  O --> S["loupe_search<br/>where a string is"]
  R -- "a body id" --> T["loupe_read<br/>a slice of text"]
  S -- "a body id" --> T
```

The assistant reads the overview first and pulls only what it needs.

## Set it up

1. **Install Node 22 or newer.**
2. **Get `loupe-mcp.js`.** Each release has it next to `loupe.html`, signed the same way. To build it yourself, run `python3 make.py node-build`, which writes it to `dist/`.
3. **[Verify it](../../SECURITY.md#verify-your-download)** before you run it.
4. **Choose a folder that holds only samples**, not your home directory. You give it to the server with `--root`, and it is [the only place the server reads](#what-it-guarantees).
5. **Add the server to your assistant's MCP configuration**, with your own paths:

   ```json
   {
     "mcpServers": {
       "loupe": {
         "command": "node",
         "args": [
           "--permission", "--allow-worker",
           "--allow-fs-read=/opt/loupe/loupe-mcp.js", "--allow-fs-read=/home/me/samples",
           "/opt/loupe/loupe-mcp.js", "--root", "/home/me/samples"
         ]
       }
     }
   }
   ```

6. **Ask**, for example: *"Is /home/me/samples/invoice.eml malicious? What should we block?"*

The `--permission` and `--allow-…` arguments are optional, and need Node 22.13 or newer. With them, Node itself refuses to write, to start a process, and to read outside those folders. Node does follow a link that leads out of a folder; the server's own check refuses that ([details](../security/mcp-server-security.md)).

## The tools

| Tool | What it answers |
|---|---|
| `loupe_open` | The overview: what the file is, the verdict and why, and the tree of what it holds, with an id for each [artifact](glossary.md#what-loupe-reports) |
| `loupe_artifact` | One artifact by id: its verdict, detections, indicators, facts, the start of its text bodies, and the artifacts inside it |
| `loupe_read` | A slice of one text body, by body id and character offset |
| `loupe_indicators` | The indicators of the file, or of one artifact and what it holds: de-duplicated, worst first, each with where it was found |
| `loupe_search` | Where a string or regular expression occurs in the text Loupe holds, as ids and character offsets |
| `loupe_summary` | The whole [Summary](exports.md#summarize-button), at a size the assistant chooses |

- **Every tool takes the file's path**, absolute or relative to the first `--root` folder.
- **A text body** is text the report keeps for an artifact: a macro's or script's source, a decoded payload, an email's message, a document's text.
- **Each reason for the verdict** in the overview names the artifact that set it.
- **`loupe_indicators`** includes the SHA-256 of the file and of every file inside it. It answers as a table, or as plain lists per type for a blocklist.
- **Known-good infrastructure** on the [nicelist](glossary.md#what-loupe-reports) is left out of the indicators unless the assistant asks for it.
- **`loupe_search`** looks in text bodies, names, indicators, detections and facts.

## How it answers

- **Same analysis as `loupe.html`.** It is built from the same sources: the file goes through the page's own analysers, YARA rules, decoders and [contents scan](glossary.md#files-inside-files), and the report is the page's report.
- **Logs and tables too.** EVTX, CSV, PCAP, browser history and other files the page opens as a Timeline are analysed like any other file.
- **Bounded answers.** Every answer has a default size, a parameter for more, and a line that says what was left out and how to get it.
- **File text is fenced.** Text from the file is in code spans and fenced blocks, [as in the Summary](exports.md#text-from-the-file-is-fenced). The server's instructions tell the assistant how to read them.
- **Limits.** A file that is too large is refused, and an analysis that takes too long or too much memory is stopped. The answer names the limit and the option that raises it; `node loupe-mcp.js --help` lists them.
- **Reports kept in memory**, 16 by default, so that the other tools answer at once. A file that changes on disk is analysed again, and the answer says so.

## What it does not check

A report says what this program could not check: a **Not checked here** line in the overview and the Summary, `unavailable` in the report's JSON.

- QR codes in images other than PNG and TIFF, and on PDF and OneNote pages.
- What the page finds in the text of its rendered view of a file that is not plain text: indicators, decoded payloads and, for some formats, YARA matches.

## Without an assistant

One analysis from the command line:

```bash
node loupe-mcp.js analyse FILE              # the report as JSON
node loupe-mcp.js analyse FILE --markdown   # the Summary
```

## What it guarantees

- **It reads only what you allow:** regular files under the `--root` folders. Everything else is refused, including links that lead out.
- **It reads a file and never runs it.** It sends nothing anywhere and writes no files.
- **It cannot stop a model from believing what it reads.** A file can hold text written to mislead the assistant, so treat its conclusions with the same care as the sample.

The guarantees in full, and their limits, are on [The MCP server](../security/mcp-server-security.md).
