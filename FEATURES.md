# Loupe — Feature Reference

> What Loupe shows you, one format at a time. The user manual.
>
> - Quick overview → [README.md](README.md)
> - Threat model & vulnerability reporting → [SECURITY.md](SECURITY.md)
> - Build instructions, architecture, and contributor conventions → [CONTRIBUTING.md](CONTRIBUTING.md)

---

This file is the index of the feature reference. Each area below has a line or two here and its detail on a page under [`wiki/features/`](wiki/README.md).

## 📑 Contents

- [Supported Formats](#-supported-formats)
- [Security Analysis](#-security-analysis)
- [Timeline](#-timeline)
- [Scratchpad](#️-scratchpad)
- [User Interface](#-user-interface)
- [Exports](#-exports)
- [MCP server for AI assistants](#-mcp-server-for-ai-assistants)
- [Glossary](#-glossary)

Sample files for every supported format, with a guided tour, are in [`examples/README.md`](examples/README.md).

## 🛡 Supported Formats

[Supported formats](wiki/features/supported-formats.md): every kind of file Loupe opens, by category, with its extensions. A file is identified by its bytes, so a renamed or extensionless one still reaches the right analyser.

## 🔬 Security Analysis

What Loupe finds in each kind of file and how it rates it, a page per family of formats.

- [Cross-cutting](wiki/features/cross-cutting-analysis.md)
- [Deobfuscation](wiki/features/deobfuscation.md)
- [IOC extraction](wiki/features/ioc-extraction.md)
- [Documents & Office](wiki/features/documents-and-office.md), [PDF](wiki/features/pdf.md), [Email](wiki/features/email.md)
- [Windows](wiki/features/windows-and-macos.md#windows), [Windows installers and packages](wiki/features/windows-installers.md)
- [Native binaries (PE / ELF / Mach-O)](wiki/features/native-binaries.md) (continued: [What a program carries](wiki/features/what-a-program-carries.md), [.NET, Python, AutoIt and Go programs](wiki/features/dotnet-python-autoit-go.md))
- [macOS scripts, property lists & installers](wiki/features/windows-and-macos.md#macos-scripts-property-lists--installers)
- [Browser extensions](wiki/features/browser-extensions-and-npm.md#browser-extensions)
- [npm packages](wiki/features/browser-extensions-and-npm.md#npm-packages)
- [Crypto](wiki/features/certificates-and-openpgp.md)
- [Scripts, Java, web & images](wiki/features/scripts-java-web-images.md), [Java archives and class files](wiki/features/java.md)
- [Archive drill-down](wiki/features/archives.md)

## 📈 Timeline

[Timeline](wiki/features/timeline.md): the view that logs and tables open in (CSV, EVTX, PCAP, browser history, a dozen log formats), with filters, a query language, detections, merged sources and pivots.

- [Workflow](wiki/features/timeline.md#workflow)
- [Mechanics](wiki/features/timeline.md#mechanics)
- [Timeline log formats](wiki/features/timeline-log-formats.md)

## ✏️ Scratchpad

[Scratchpad](wiki/features/scratchpad.md): a place to work a script by hand when the automatic deobfuscation stops short. Steps are applied in order and each shows its output; nothing is run.

## 🎨 User Interface

[User interface](wiki/features/user-interface.md): themes, settings, the workspace of open files, navigation, the grid, and keyboard shortcuts.

## 📤 Exports

[Exports](wiki/features/exports.md): what leaves the page: the raw file, the Summary, the report as JSON, IOCs as JSON or CSV, STIX and MISP.

- [Format × contents matrix](wiki/features/exports.md#format--contents-matrix)
- [Summarize button](wiki/features/exports.md#summarize-button)
- [Export menu actions](wiki/features/exports.md#export-menu-actions)
- [The report](wiki/features/exports.md#the-report)
- [STIX 2.1 IOC → pattern mapping](wiki/features/exports.md#stix-21-ioc--pattern-mapping)
- [MISP IOC → attribute mapping](wiki/features/exports.md#misp-ioc--attribute-mapping)

## 🤖 MCP server for AI assistants

[MCP server for AI assistants](wiki/features/mcp-server.md): `loupe-mcp.js` runs the same analysis as a local MCP server, so an assistant can read a file's report piece by piece.

## 📖 Glossary

[Glossary](wiki/features/glossary.md): the words this wiki uses, each in one sentence.
