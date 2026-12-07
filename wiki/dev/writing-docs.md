# Writing docs

[Loupe wiki](../README.md) › [CONTRIBUTING.md](../../CONTRIBUTING.md)

How to write a page of this wiki so that a person can read it. Every page follows these rules, and the `doc-size` gate enforces the ones a script can check.

## Who reads a page

| Pages | Reader | What they want to know |
|---|---|---|
| `wiki/features/` | Someone with a file to check | What Loupe shows them and what it flags |
| `wiki/security/` | Someone deciding whether to trust Loupe | What it guarantees, its limits, and what happens at a limit |
| `wiki/dev/` | Someone about to change the code | The rules to keep and where things live |

## The rules

1. **Start with what it is for.** One or two plain sentences a newcomer understands, before any detail.
2. **Say what the reader gets, not how the code does it.** How it works belongs in code comments and tests. Developer pages state the contract and name the file; they do not retell the code.
3. **One idea per row or bullet.** A table cell is a phrase or one sentence. If a cell needs more, it is a section: give it a heading.
4. **Plain English.** Short sentences, active voice, everyday words. Use the words of the [Glossary](../features/glossary.md), and add a word there when a page needs a new one.
5. **Curate.** Cover the cases a reader will meet, not every case the code handles. Group a list that runs past about seven items.
6. **One place per fact.** Link to the page that owns it instead of repeating it.
7. **The code wins.** Every statement is true of the code as it is. When a page and the code disagree, fix the page and say so in the pull request.
8. **Add, don't append.** A change adds a row or a bullet, or changes a sentence. It never appends caveats to an existing cell.

## Pick the right shape

| Content | Shape |
|---|---|
| Things with the same attributes (formats, limits, options) | Table |
| Separate points | Bullets |
| A sequence | Numbered steps |
| What must and must never be done | Numbered rules, each naming its file |
| A flow, a structure, who hands what to whom | Diagram |
| Why something is so | A short paragraph |

## Diagrams

Diagrams are [Mermaid](https://mermaid.js.org/) code blocks. GitHub draws them in the repository and on the Wiki tab.

- About ten boxes, plain words first. On a developer page a box may add the function it stands for.
- A chain runs top to bottom (`flowchart TD`). Use `flowchart LR` when the flow branches into rows: GitHub's zoom buttons cover the bottom right corner of a single row.
- Simple ids, and at most three short lines in a box.
- Put a label in double quotes when it holds anything but letters, digits and spaces.
- No HTML in a label except `<br/>`.

## Numbers and names

| Kind of page | How it gives a limit |
|---|---|
| Security | A row per limit: its constant, its value, what it stops |
| Features | Says that a limit exists and links to the security page |
| Developer | Names the constant and its file |

- Write `10,000`, not `10 000` or `10000`. Sizes are in KiB, MiB and GiB.
- Severities are lower-case words: `info`, `low`, `medium`, `high`, `critical`.
- A name the app shows is in bold, written as the app writes it: **Files inside**.
- Function, constant and file names stay off features pages.

## What does not belong on a page

- Edge cases that only a test would meet.
- The history of a fix, or what a review found.
- A second description of something another page owns.
- How a function works, step by step.

## Limits the gate enforces

| What | Cap |
|---|---|
| Words in one table cell, bullet or paragraph | 50 |
| Size of one page | 12,000 bytes |

`python make.py doc-size` checks both (`DOC_CAPS` in `scripts/build/gates/doc_size.py`). Most pages are 3 to 8 KB. A page that reaches the cap is split by topic.

## Shape of a page

1. `# Title`, an empty line, then the breadcrumb line. The `doc-wiki` gate requires all three.
2. One or two sentences on what the page is about.
3. A diagram, when the page describes a flow.
4. Sections with short headings. Keep a heading that other pages or code comments name.

## Before and after

A cell that grew one caveat at a time (the first third of it):

```text
One budget per top-level load (`App._archiveBudget`, reset with the decode
budget; one per contents scan and per Node analysis), shared by every archive
in it. Entries listed count against the entry cap. Bytes count what is
actually unpacked and handed to the analysis (`ArchiveBudget.decoded`: 7z
members, ZIP-family members the contents scan inflates), not the sizes
headers declare: a listing passes no bytes, so…
```

The same limit, written for a reader:

| Limit | Value | What it stops |
|---|---|---|
| Archive budget (`MAX_AGGREGATE_*`) | 50,000 entries, 256 MiB unpacked | Archives inside archives that unpack without end |

- One budget covers a dropped file and every archive inside it.
- It counts the bytes Loupe really unpacks, not the sizes an archive declares.
- When it runs out, the files not reached are marked as not analysed.

Three pages to copy from: [What a program carries](../features/what-a-program-carries.md), [Archive and codec limits](../security/archive-and-codec-limits.md), [Architecture](architecture.md).
