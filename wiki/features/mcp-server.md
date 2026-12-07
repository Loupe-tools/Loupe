# 🤖 MCP server for AI assistants

[Loupe wiki](../README.md) › [FEATURES.md](../../FEATURES.md)

`loupe-mcp.js` is Loupe as a local [Model Context Protocol](https://modelcontextprotocol.io) server: one Node file, built from the same sources as the page, with no dependencies and no network. It ships with each release next to `loupe.html`, signed the same way; `python3 make.py node-build` builds it into `dist/`. An assistant gives it a path; it analyses the file the way the page does and answers questions about the report one piece at a time, so the assistant reads the overview first and pulls only what it needs. The threat model is in [SECURITY.md](../security/mcp-server-security.md).

**Setup.** It needs Node 22 or newer; [verify it](../../SECURITY.md#verify-your-download) before you run it. It only reads files under the folders you give it with `--root`. Give it a folder of samples, not your home directory:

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

The `--permission` flags are optional: they have Node itself refuse to read anywhere else, write or start processes. Then ask, for example, *"Is /home/me/samples/invoice.eml malicious? What should we block?"*.

| Tool | Answers with |
|---|---|
| `loupe_open` | The overview: what the file is, the verdict and why (each reason followed to the artifact that set it), and the tree of what it holds with an id per artifact. |
| `loupe_artifact` | One artifact by id: its findings, indicators, facts, the start of its text bodies, and the artifacts inside it. |
| `loupe_read` | A slice of one text body (macro or script source, decoded payload, message, document text) by body id and character offset. |
| `loupe_indicators` | The indicators of the file or one artifact and what it holds, de-duplicated, worst first, with where each was found and the SHA-256 of every file; as a table or as plain lists per type for a blocklist. Known-good infrastructure is left out unless asked for. |
| `loupe_search` | Where a string or regular expression occurs in the text Loupe holds (bodies, names, indicators, findings, facts), as ids and character offsets. |
| `loupe_summary` | The Summary, at a size the assistant chooses. |

- **Same analysis.** The file goes through the page's own analysers, YARA rules, decoders and contents scan (the path the page runs for every file inside a container), and the report is the page's report. A report says what this program could not check (**Not checked here**, `unavailable` in the JSON): QR codes in images other than PNG and TIFF and in PDF / OneNote pages, and indicators the page finds in the text of its rendered view of a non-text file.
- **Bounded answers.** Every answer has a default size, a parameter for more, and a line saying what was left out and how to get it.
- **Fenced.** The file's text is in code spans and fenced blocks, as in the Summary; the server's instructions tell the assistant how to read them.
- **Only the folders it is given.** It reads regular files under the `--root` folders it was started with and refuses everything else, including links that lead out.
- **Kept in memory.** Reports stay in memory (16 by default) so the other tools answer at once; a file that changes on disk is analysed again and the answer says so.
- **Logs and tables** (EVTX, CSV, PCAP, browser history and other files the page opens as a Timeline) are analysed like any other file, as the page's contents scan analyses them.
- **Command line.** `node loupe-mcp.js analyse FILE` prints the report as JSON, or with `--markdown` the Summary.
