# Loupe wiki

Loupe's reference, one page per topic, written for a person to read. [Writing docs](dev/writing-docs.md) has the rules a page follows.

- **Start pages.** [FEATURES.md](../FEATURES.md), [SECURITY.md](../SECURITY.md) and [CONTRIBUTING.md](../CONTRIBUTING.md), at the root of the repository, index these pages.
- **Edit here.** A page changes in the same commit as the code it describes. The repository's [Wiki tab](https://github.com/Loupe-tools/Loupe/wiki) is a copy, generated on each merge to `main`: never edit it there.
- **A new page** gets a line here and an entry in its start page. `python make.py` checks the links, the sizes, and that the Wiki tab builds.
- **Not under `docs/`.** That folder is published with the app.

## Features

What Loupe shows you, one format at a time. Start page: [FEATURES.md](../FEATURES.md).

- [Glossary](features/glossary.md): The words this wiki uses, each in one sentence.
- [Supported formats](features/supported-formats.md): Every kind of file Loupe opens, by category, with its extensions.
- [Cross-cutting analysis](features/cross-cutting-analysis.md): What Loupe does with any file: the verdict and what drives it, files inside files, damaged files, YARA and hashes.
- [Deobfuscation](features/deobfuscation.md): How encoded content is decoded layer by layer, and how a script's hidden strings are worked out without running it.
- [IOC extraction](features/ioc-extraction.md): The indicators Loupe pulls out (URLs, addresses, hashes, paths, secrets), how disguised ones are uncovered, and how to use the list.
- [Documents & Office](features/documents-and-office.md): Office macros and embedded objects, Word, Excel and PowerPoint checks, OneNote and RTF.
- [PDF](features/pdf.md): What Loupe checks in a PDF: actions, JavaScript, attachments, and how each is rated.
- [Email](features/email.md): What Loupe checks in an `.eml` or `.msg` message: the sender, the authentication results, the body and the attachments.
- [Windows and macOS formats](features/windows-and-macos.md): Shortcuts, HTA, and Windows settings and link files; AppleScript, property lists, DMG, PKG and `.app` bundles.
- [Windows installers and packages](features/windows-installers.md): MSI installers, ClickOnce, and MSIX / APPX packages: what Loupe shows and how it rates them.
- [Native binaries (PE / ELF / Mach-O)](features/native-binaries.md): The triage banner, headers, security features, capabilities and ATT&CK mapping, exports, overlays and strings of an executable.
- [What a program carries](features/what-a-program-carries.md): The files inside an executable (resources, overlays, installers, self-extractors, packed payloads), each analysed as a file.
- [.NET, Python, AutoIt and Go programs](features/dotnet-python-autoit-go.md): .NET assemblies and bundles, Python packed into a program, compiled AutoIt scripts, and Go build info.
- [Browser extensions and npm packages](features/browser-extensions-and-npm.md): CRX and XPI manifests, permissions and verdict; npm manifests, lifecycle hooks, dependencies and lockfiles.
- [Crypto: X.509 and OpenPGP](features/certificates-and-openpgp.md): X.509 certificates, PKCS#12 containers and OpenPGP keys: what is parsed and what is flagged.
- [Scripts, Java, web & images](features/scripts-java-web-images.md): Script scanning, Python bytecode, SVG, HTML phishing checks, images, QR codes and TIFF metadata.
- [Java archives and class files](features/java.md): What Loupe reads from a JAR or a class file, what its code is flagged for, and how it is rated.
- [Archive drill-down](features/archives.md): ZIP, 7z, RAR, TAR, cabinets, disk images and folders: what is unpacked, what the listing flags, what stays locked, and how a damaged ZIP is read.
- [Timeline](features/timeline.md): The view logs and tables open in: what opens as one, filters and the query language, detections, merged logs, pivots and exports.
- [Timeline log formats](features/timeline-log-formats.md): The log formats a Timeline reads, and the columns each one gives.
- [Scratchpad](features/scratchpad.md): Working a script by hand: steps, hand edits, Auto, and the list of operations.
- [User interface](features/user-interface.md): Themes, settings, the workspace, navigation, the grid, keyboard shortcuts and the other parts of the page.
- [Exports](features/exports.md): The Export menu, the Summary, the report as JSON, and the STIX and MISP mappings.
- [MCP server for AI assistants](features/mcp-server.md): `loupe-mcp.js`: the tools it gives an assistant and what it guarantees.

## Security

The threat model, the limits and the CSP. The policy itself (supported versions, verifying a download, reporting a vulnerability) is in [SECURITY.md](../SECURITY.md).

- [Threat model](security/threat-model.md): What Loupe guarantees and what it does not, untrusted text in exported reports, and the data kept in the browser.
- [The MCP server (`dist/loupe-mcp.js`)](security/mcp-server-security.md): The Node build as a surface of its own: file-system scope, isolation, fencing, prompt injection.
- [Parser limits](security/parser-limits.md): The limits every file is under: depth, sizes, counts and time, what is shown, and the heap-budget gate.
- [Limits of the contents scan, the report and the tools](security/scan-and-tool-limits.md): The limits of the contents scan, the report, the scratchpad and the MCP server.
- [Archive and codec limits](security/archive-and-codec-limits.md): The limits on the decompressors, on 7z, RAR 5 and cabinet reading, on self-extractors, and how a damaged ZIP is read.
- [Installer limits](security/installer-limits.md): The limits on reading NSIS and Inno Setup installers: their scripts, setup data, listings and files.
- [Limits on what is read from programs](security/program-reader-limits.md): The limits on Java classes, .NET metadata, Python code, compiled AutoIt scripts, Go build info and the files an executable carries.
- [Limits of the readers on the page's thread](security/page-thread-reader-limits.md): The counts that bound the `.ppt`, binary property list, e-mail and `.reg` readers, which no timer can stop.
- [Script evaluator limits](security/script-evaluator-limits.md): The budgets of the VBScript / VBA, JScript, PowerShell and cmd.exe evaluators.
- [Full Content-Security-Policy](security/content-security-policy.md): Every directive of the page's CSP and what it is for.
- [Security design decisions](security/security-design-decisions.md): The decisions behind Loupe's security posture, each with its rationale.

## Development

Building, testing and the contracts the code keeps. Start page: [CONTRIBUTING.md](../CONTRIBUTING.md).

- [Footguns cheat-sheet](dev/footguns-cheat-sheet.md): The rules to read before opening a PR, each enforced by a gate or paid for at run time.
- [Building from source](dev/building-from-source.md): The commands, how the page is assembled, why the build is reproducible, and what CI, a release and the Wiki tab run.
- [Gates and build steps](dev/gates.md): The 31 steps of `python make.py`, what each one checks, and how to run one alone.
- [Testing](dev/testing.md): The test layers, what each proves, how to run it, and how recorded files are re-recorded.
- [Architecture & signal chain](dev/architecture.md): The parts of Loupe on one map, how a file travels from drop to sidebar, the UI design system, the render-epoch contract, drill-down and the sandbox helper.
- [Workspace and scratchpad](dev/workspace-and-scratchpad.md): The list of open files and the rules of loads, merges and hidden views; how the scratchpad is built and the rules its steps keep.
- [The contents scan](dev/contents-scan.md): How a container lists its files, how each is analysed in the background, and the rules a new container keeps.
- [The contents scan's order](dev/contents-scan-order.md): What the scan reads first, and how a container's files wait for their turn.
- [The report and the Summary](dev/report-and-summary.md): `LoupeReport`: one tree per analysed file, the shape of a node, the rules it keeps, and the Markdown Summary written from it.
- [Report facts](dev/report-facts.md): What a renderer leaves on its findings for the report, and how to add a format's facts.
- [The Node build (MCP server)](dev/node-build.md): `dist/loupe-mcp.js`: how the page's sources run under Node, the files of `src/node/`, the parity rule, and how to add a tool.
- [Workers and the YARA cost model](dev/workers-and-yara.md): Where each YARA scan runs and what bounds it; the worker channels, and the rules for a job in a worker.
- [Encoded content and deobfuscation pipeline](dev/encoded-content-pipeline.md): How hidden content is found and decoded: finders, the recursion, decoded-layer YARA, and the stitched script.
- [Script evaluators](dev/script-evaluators.md): The VBScript / VBA, JScript, PowerShell and cmd.exe evaluators: where they live and the rules a change must keep.
- [Renderer contract](dev/renderer-contract.md): What a renderer is, the five rules it keeps, its optional hooks, capability rolls and the registry.
- [RowStore and synthetic file roots](dev/rowstore-and-folder-roots.md): The contract of the row container behind large tables, and of a dropped folder opened as one container.
- [Risk tier calibration](dev/risk-tier-calibration.md): How the verdict is computed, how a lost analysis is said, the renderer's tier, and evidence groups.
- [Risk tiers by format](dev/risk-tiers-by-format.md): The rating rules PDFs, installers and Java archives follow, and why.
- [Program readers](dev/program-readers.md): The rules of the readers of what a program carries: .NET, Python, compiled AutoIt, and the files inside an executable.
- [IOC conventions](dev/ioc-conventions.md): The IOC entry shape, `pushIOC` and its checklist, HOSTNAME vs DOMAIN, merging decoded IOCs, and nicelist tags.
- [Footguns & tripwires](dev/footguns-and-tripwires.md): Build artefacts, regex safety, linear-time regular expressions on file text, renderer conventions and build determinism.
- [Persistence keys](dev/persistence-keys.md): Every `localStorage` key and the IndexedDB store: what it holds, who writes it, and the rules for adding one.
- [Writing docs](dev/writing-docs.md): How to write a page a person can read: the rules, the shape to pick, and the limits the gate enforces.
- [Adding things](dev/adding-things.md): Recipes: a renderer, a YARA rule, a scratchpad operation, an export format, a theme, a vendored library, a security-relevant default.
