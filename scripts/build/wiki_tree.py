"""The Wiki tab's content, built from the pages under ``wiki/``.

The pages in the repository are the ones people edit. The repository's
GitHub wiki is a copy of them, made here: one file per page, a home page
from ``wiki/README.md``, a sidebar and a footer. ``scripts/publish_wiki.py``
writes the copy and pushes it; the ``doc-wiki`` gate builds it on every
``python make.py`` so that a change which would break it fails first.

What the wiki does with files, read off the live one:

* A page's address and the title shown above it are its file name: one flat
  namespace whatever folder a file is in, ``-`` shown as a space, names
  compared without case and with a space equal to ``-``. Front matter and a
  leading ``# Title`` do not change the title, so a page here loses its
  ``# Title`` line and is named after its file, in the case its label in
  ``wiki/README.md`` gives those words (``mcp-server.md`` → ``MCP-server``).
* ``Home.md`` is the landing page, at ``/wiki``. A relative link there
  resolves against the repository, not the wiki, so every link between
  pages is written as an absolute URL.
* ``_Sidebar.md`` and ``_Footer.md`` are shown on every page.
* Headings get the anchors they get in the repository's rendering.

Reading Markdown is ``doc_links.Doc``'s job: this module only moves lines
and replaces the destinations that reader found. Standard library only.
"""
from __future__ import annotations

import os
import re
from typing import NamedTuple, Optional
from urllib.parse import quote, unquote

from .gates.doc_links import Doc, Slugger, checkout_files, read_text

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

REPOSITORY = 'Loupe-tools/Loupe'
BRANCH = 'main'
SOURCE_DIR = 'wiki'
HOME_SOURCE = 'wiki/README.md'
# A folder of pages and the root doc that indexes it.
ROOT_INDEX = {
    'features': 'FEATURES.md',
    'security': 'SECURITY.md',
    'dev': 'CONTRIBUTING.md',
}
HOME_FILE = 'Home.md'
SIDEBAR_FILE = '_Sidebar.md'
FOOTER_FILE = '_Footer.md'

# What a commit of this output depends on (publish_wiki.py names the last
# commit that changed one of them; wiki.yml runs on a push that does).
INPUTS = (
    'wiki',
    'scripts/publish_wiki.py',
    'scripts/build/wiki_tree.py',
    'scripts/build/gates/doc_links.py',
)

_MD_EXT = ('.md', '.markdown')
_NAME_RE = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*\Z')
_WORD_RE = re.compile(r'[A-Za-z0-9]+')
_SCHEME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.\-]*:')
# On the home page the wiki is its own start page: the pointer to the root
# doc that indexes a group in the repository is left out.
_START_PAGE_RE = re.compile(r' Start page: \[[^\]\n]*\]\([^)\s]*\)\.')
_URL_SAFE = "-._~/"


def wiki_key(name: str) -> str:
    """A page name as the wiki compares it: no case, and a space is a `-`."""
    return name.lower().replace(' ', '-')


def reserved(name: str) -> Optional[str]:
    """Why the wiki would not show a page of this name as a page, or None."""
    if wiki_key(name) == 'home':
        return 'is the wiki\'s landing page (made from wiki/README.md)'
    if name.startswith('_'):
        return 'starts with "_", which the wiki keeps for itself (_Sidebar, _Footer, _Header, its own addresses)'
    return None


def wiki_name(stem: str, label: str) -> str:
    """A page's name on the wiki: its file name, cased as its label writes the words.

    The first word gets a capital. A word the label writes with capitals of
    its own (`IOC`, `macOS`) is written that way; the capital that only
    starts the label is not one.
    """
    cased: dict[str, str] = {}
    for k, word in enumerate(_WORD_RE.findall(label)):
        if k == 0 and word == word.capitalize():
            continue
        cased.setdefault(word.lower(), word)
    parts = [cased.get(word, word) for word in stem.split('-')]
    parts[0] = parts[0][:1].upper() + parts[0][1:]
    return '-'.join(parts)


class Page(NamedTuple):
    source: str     # wiki/features/archives.md
    folder: str     # features
    name: str       # Archives: the file on the wiki is Archives.md
    label: str      # as wiki/README.md lists it
    group: str      # the heading it is listed under there


class Tree(NamedTuple):
    files: dict            # file name on the wiki -> its text
    pages: list            # [Page], in the order wiki/README.md lists them
    sources: list          # every page file under wiki/, listed there or not
    problems: list         # why it cannot be published; empty when it can


def resolve(rel: str, dest: str) -> Optional[tuple[str, str]]:
    """(path in the checkout, fragment) a relative link of `rel` names, or
    None: an absolute link, one with a query, or one that leaves the checkout."""
    target = dest.strip()
    if not target or _SCHEME_RE.match(target) or target.startswith('//') or '?' in target:
        return None
    path, _hash, frag = target.partition('#')
    path = unquote(path)
    if not path:
        return rel, unquote(frag)
    joined = path.lstrip('/') if path.startswith('/') else os.path.join(os.path.dirname(rel), path)
    norm = os.path.normpath(joined).replace(os.sep, '/')
    if norm == '.':
        norm = ''
    if norm == '..' or norm.startswith('../') or os.path.isabs(norm):
        return None
    return norm, unquote(frag)


class _Source(NamedTuple):
    lines: list
    doc: Doc
    keep_from: int         # first line (1-based) that is published
    anchors: dict          # anchor in the source -> anchor when published ('' = the top of the page)


def _source(text: str, keep_from: int) -> _Source:
    """A source file and what its anchors become once the lines before `keep_from` are gone."""
    doc = Doc(text)
    slugger = Slugger()
    anchors: dict[str, str] = {}
    for line, _level, title, anchor in doc.headings:
        # A heading that is not published is the top of the page.
        anchors.setdefault(anchor, slugger.add(title) if line >= keep_from else '')
    for anchor in doc.anchors:
        anchors.setdefault(anchor, anchor)
    return _Source(text.split('\n'), doc, keep_from, anchors)


class _Builder:
    def __init__(self, root: str, commit: Optional[str], repository: str) -> None:
        self.root = root
        self.commit = commit
        self.repo_url = f'https://github.com/{repository}'
        self.raw_url = f'https://raw.githubusercontent.com/{repository}/{BRANCH}'
        self.wiki_url = f'{self.repo_url}/wiki'
        self.problems: list[str] = []
        files = checkout_files(root)
        self.present = set(files)
        self.dirs: set[str] = set()
        for rel in files:
            parts = rel.split('/')
            for k in range(1, len(parts)):
                self.dirs.add('/'.join(parts[:k]))
        self.sources: dict[str, Optional[_Source]] = {}
        self.pages: dict[str, Page] = {}       # by source path
        self.order: list[Page] = []
        self.groups: list[tuple[str, str]] = []  # (heading, its anchor on the published home page)

    # ── Reading ──────────────────────────────────────────────────────────

    def _load(self, rel: str, keep_from: int = 1) -> Optional[_Source]:
        if rel not in self.sources:
            text, problem = read_text(self.root, rel)
            if problem:
                self.problems.append(f'{rel}: {problem}')
            self.sources[rel] = _source(text, keep_from) if text is not None else None
        return self.sources[rel]

    def _page_files(self) -> list[tuple[str, str, str]]:
        """(source, folder, stem) of each page under wiki/ that can be one."""
        found: list[tuple[str, str, str]] = []
        seen: dict[str, str] = {}
        for rel in sorted(self.present):
            if not rel.startswith(SOURCE_DIR + '/') or not rel.lower().endswith(_MD_EXT) or rel == HOME_SOURCE:
                continue
            parts = rel.split('/')
            stem, ext = os.path.splitext(parts[-1])
            if len(parts) != 3 or parts[1] not in ROOT_INDEX:
                folders = ', '.join(f'{SOURCE_DIR}/{f}/' for f in ROOT_INDEX)
                self.problems.append(
                    f'{rel}: a page is a file of {folders}, not of a folder inside one; move it '
                    f'(a new folder needs its root doc in ROOT_INDEX, scripts/build/wiki_tree.py)'
                )
                continue
            why = reserved(stem)
            if why:
                self.problems.append(f'{rel}: the name "{stem}" {why}; rename the file')
                continue
            if ext != '.md' or not _NAME_RE.match(stem):
                self.problems.append(
                    f'{rel}: a page is named in lower-case words joined by "-" and ends in .md '
                    f'(its address on the wiki is made from the name); rename the file'
                )
                continue
            # The wiki has one namespace: the folder is not part of a page's address.
            key = wiki_key(stem)
            if key in seen:
                self.problems.append(
                    f'{rel}: on the wiki this is the same page as {seen[key]} '
                    f'(page names are compared without their folder or case); rename one of them'
                )
                continue
            seen[key] = rel
            found.append((rel, parts[1], stem))
        return found

    def _read_home(self, candidates: list[tuple[str, str, str]]) -> Optional[_Source]:
        """wiki/README.md: the groups, and the label each page is listed under."""
        if HOME_SOURCE not in self.present:
            self.problems.append(f'{HOME_SOURCE}: not found; it lists the pages and becomes the wiki\'s home page')
            return None
        text, problem = read_text(self.root, HOME_SOURCE)
        if text is None:
            self.problems.append(f'{HOME_SOURCE}: {problem}')
            return None
        probe = Doc(text)
        group_lines = [line for line, level, _t, _a in probe.headings if level == 2]
        if not group_lines:
            self.problems.append(
                f'{HOME_SOURCE}: no "## Group" heading; the pages are listed under one heading per group'
            )
            return None
        home = _source(text, group_lines[0])
        self.sources[HOME_SOURCE] = home
        heading_at = {line: (title, home.anchors[anchor])
                      for line, level, title, anchor in home.doc.headings if level == 2}
        stems = {rel: (folder, stem) for rel, folder, stem in candidates}
        listed: dict[str, int] = {}
        folder_group: dict[str, str] = {}
        group_folder: dict[str, str] = {}
        group: Optional[str] = None
        first_link: dict[int, object] = {}
        for span in home.doc.spans:
            if span.line not in first_link or span.start < first_link[span.line].start:
                first_link[span.line] = span
        for lineno, line in enumerate(home.lines, start=1):
            if lineno in heading_at:
                group = heading_at[lineno][0]
                self.groups.append(heading_at[lineno])
            span = first_link.get(lineno)
            # A page is listed by a bullet that starts with the link to it.
            if span is None or not line.startswith('- [') or line[span.start - 2:span.start] != '](':
                continue
            target = resolve(HOME_SOURCE, span.dest)
            if target is None or target[0] not in stems:
                continue
            rel = target[0]
            where = f'{HOME_SOURCE}:{lineno}'
            if rel in listed:
                self.problems.append(f'{where}: {rel} is already listed on line {listed[rel]}; list a page once')
                continue
            listed[rel] = lineno
            if group is None:
                self.problems.append(f'{where}: {rel} is listed above the first "## Group" heading; move the line under its group')
                continue
            folder, stem = stems[rel]
            if folder_group.setdefault(folder, group) != group or group_folder.setdefault(group, folder) != folder:
                self.problems.append(
                    f'{where}: {rel} is listed under "{group}", but the pages of {SOURCE_DIR}/{folder}/ are '
                    f'under "{folder_group[folder]}" and "{group}" holds the pages of '
                    f'{SOURCE_DIR}/{group_folder[group]}/; a group is one folder'
                )
                continue
            label = line[3:span.start - 2]
            page = Page(rel, folder, wiki_name(stem, label), label, group)
            self.pages[rel] = page
            self.order.append(page)
        for rel, folder, stem in candidates:
            if rel not in listed:
                self.problems.append(
                    f'{rel}: not listed in {HOME_SOURCE}; add a line '
                    f'"- [Title]({folder}/{stem}.md): what the page holds." under its group there '
                    f'(the wiki\'s sidebar and home page are made from that list)'
                )
        return home

    # ── Links ────────────────────────────────────────────────────────────

    def _page_url(self, source: str) -> str:
        return self.wiki_url if source == HOME_SOURCE else f'{self.wiki_url}/{self.pages[source].name}'

    def _place(self, rel: str, lineno: int, dest: str, embedded: bool) -> Optional[str]:
        """Where a link of `rel` points once published. None: leave it as written.

        A link that has no place adds a problem and is left as written.
        """
        where = f'{rel}:{lineno}: link to {dest!r}'
        target = dest.strip()
        if not target:
            self.problems.append(f'{where}: empty target')
            return None
        if _SCHEME_RE.match(target) or target.startswith('//'):
            return None
        if '?' in target:
            self.problems.append(f'{where}: a "?query" has no place on the wiki; link without it')
            return None
        resolved = resolve(rel, target)
        if resolved is None:
            self.problems.append(f'{where}: points outside the repository')
            return None
        path, frag = resolved
        if path in self.pages or path == HOME_SOURCE:
            other = self.sources.get(path)
            if other is None:
                return None     # the page could not be read: said where it was
            new = ''
            if frag:
                if frag not in other.anchors:
                    self.problems.append(f'{where}: no heading in {path} has the anchor #{frag}')
                    return None
                new = other.anchors[frag]
            if embedded:
                self.problems.append(f'{where}: a page cannot be shown as an image')
                return None
            if path == rel and new:
                return '#' + quote(new, safe=_URL_SAFE)
            return self._page_url(path) + ('#' + quote(new, safe=_URL_SAFE) if new else '')
        if path.startswith(SOURCE_DIR + '/') and path.lower().endswith(_MD_EXT) and path in self.present:
            # Reported once already, where the pages are found.
            return None
        if path in self.present:
            if embedded:
                return f'{self.raw_url}/{quote(path, safe=_URL_SAFE)}'
            if frag and path.lower().endswith(_MD_EXT):
                other = self._load(path)
                if other is not None and frag not in other.anchors:
                    self.problems.append(f'{where}: no heading in {path} has the anchor #{frag}')
                    return None
            return (f'{self.repo_url}/blob/{BRANCH}/{quote(path, safe=_URL_SAFE)}'
                    + ('#' + quote(frag, safe=_URL_SAFE) if frag else ''))
        if not embedded and not frag and (path == '' or path in self.dirs):
            return f'{self.repo_url}/tree/{BRANCH}/{quote(path, safe=_URL_SAFE)}' if path else self.repo_url
        self.problems.append(f'{where}: {path or "the repository root"} is not a file of the checkout')
        return None

    def _rewrite(self, rel: str, src: _Source, skip: frozenset = frozenset()) -> list[str]:
        """The published lines of a source: from `keep_from` on, every link placed."""
        by_line: dict[int, list] = {}
        for span in src.doc.spans:
            if span.line >= src.keep_from and span.line not in skip:
                by_line.setdefault(span.line, []).append(span)
        out: list[str] = []
        for lineno in range(src.keep_from, len(src.lines) + 1):
            line = src.lines[lineno - 1]
            spans = by_line.get(lineno)
            if not spans:
                out.append(line)
                continue
            # The line is put together once, however many links it holds.
            pieces: list[str] = []
            at = 0
            for span in sorted(spans, key=lambda s: s.start):
                new = self._place(rel, lineno, span.dest, span.embedded)
                if new is None or span.start < at:
                    continue
                pieces += [line[at:span.start], new]
                at = span.end
            pieces.append(line[at:])
            out.append(''.join(pieces))
        return out

    # ── The files ────────────────────────────────────────────────────────

    def _read_page(self, page: Page) -> bool:
        """Load a page: its first three lines are its title, an empty line and
        its breadcrumb, and the published page starts after them."""
        src = self._load(page.source, keep_from=4)
        if src is None:
            return False
        rel = page.source
        heads = src.doc.headings
        if not (heads and heads[0][0] == 1 and heads[0][1] == 1 and src.lines[0].startswith('# ')):
            self.problems.append(
                f'{rel}:1: a page starts with its "# Title" (the wiki shows the page\'s name there instead)'
            )
            return False
        index = ROOT_INDEX[page.folder]
        crumb = f'[Loupe wiki](../README.md) › [{index}](../../{index})'
        if len(src.lines) < 3 or src.lines[1].strip() or src.lines[2].rstrip() != crumb:
            self.problems.append(
                f'{rel}:3: after the title and an empty line a page has its breadcrumb, written '
                f'"{crumb}" (on the wiki it becomes the way back to the page\'s group)'
            )
            return False
        return True

    def _page(self, page: Page) -> str:
        """A page without its title line, its breadcrumb pointing into the wiki."""
        rel = page.source
        src = self.sources[rel]
        group_anchor = next(anchor for title, anchor in self.groups if title == page.group)
        lines = [
            f'[Loupe wiki]({self.wiki_url}) › [{page.group}]({self.wiki_url}#{quote(group_anchor, safe=_URL_SAFE)})',
        ]
        lines += self._rewrite(rel, src)
        while lines and not lines[-1].strip():
            lines.pop()
        source_url = f'{self.repo_url}/blob/{BRANCH}/{quote(rel, safe=_URL_SAFE)}'
        lines += ['', f'<sub>Source: [`{rel}`]({source_url})</sub>', '']
        return '\n'.join(lines)

    def _home(self, src: _Source) -> str:
        readme = f'{self.repo_url}#readme'
        lines = [
            f'Loupe\'s reference, one page per topic. [Loupe]({readme}) is a file analyser that runs in '
            f'the browser from a single HTML file: nothing is uploaded, and nothing is run.',
            '',
        ]
        lines += [_START_PAGE_RE.sub('', line) for line in self._rewrite(HOME_SOURCE, src)]
        while lines and not lines[-1].strip():
            lines.pop()
        return '\n'.join(lines + [''])

    def _sidebar(self) -> str:
        lines = [f'**[Loupe wiki]({self.wiki_url})**']
        for title, anchor in self.groups:
            pages = [p for p in self.order if p.group == title]
            if not pages:
                continue
            lines += ['', f'**[{title}]({self.wiki_url}#{quote(anchor, safe=_URL_SAFE)})**', '']
            lines += [f'- [{p.label}]({self.wiki_url}/{p.name})' for p in pages]
        return '\n'.join(lines + [''])

    def _footer(self) -> str:
        folder = f'[`{SOURCE_DIR}/`]({self.repo_url}/tree/{BRANCH}/{SOURCE_DIR})'
        at = ''
        if self.commit:
            at = f' at commit [`{self.commit[:7]}`]({self.repo_url}/commit/{self.commit})'
        return (
            f'Generated from the {folder} folder of the [repository]({self.repo_url}){at}. '
            f'To change a page, edit it there: an edit made here is replaced at the next publish.\n'
        )

    def build(self) -> Tree:
        candidates = self._page_files()
        home = self._read_home(candidates)
        files: dict[str, str] = {}
        if home is not None:
            # Every page is read before a link is placed: where a link lands
            # depends on what the page it points at keeps.
            ready = [page for page in self.order if self._read_page(page)]
            files[HOME_FILE] = self._home(home)
            for page in ready:
                files[page.name + '.md'] = self._page(page)
            files[SIDEBAR_FILE] = self._sidebar()
            files[FOOTER_FILE] = self._footer()
        return Tree(files, list(self.order), [rel for rel, _f, _s in candidates], self.problems)


def build_tree(root: Optional[str] = None, commit: Optional[str] = None,
               repository: str = REPOSITORY) -> Tree:
    """The files of the Wiki tab for the checkout at `root`.

    `commit` is the commit the footer names; without one it names none.
    `problems` says why the tree cannot be published (a page that is not
    listed, a name the wiki cannot hold, a link with no place): the files
    are then incomplete and must not be.
    """
    return _Builder(root or _REPO, commit, repository).build()


def check_indexes(root: Optional[str], sources: list) -> list[str]:
    """Every page is linked from the root doc that indexes its folder."""
    root = root or _REPO
    problems: list[str] = []
    for folder, index in ROOT_INDEX.items():
        pages = [rel for rel in sources if rel.split('/')[1] == folder]
        if not pages:
            continue
        text, problem = read_text(root, index)
        if text is None:
            problems.append(f'{index}: {problem}; it is the index of the pages under {SOURCE_DIR}/{folder}/')
            continue
        linked = {target[0] for target in (resolve(index, dest) for _line, dest in Doc(text).links) if target}
        for rel in pages:
            if rel not in linked:
                problems.append(
                    f'{rel}: not linked from {index}, the index of the pages under {SOURCE_DIR}/{folder}/; '
                    f'add an entry for it there'
                )
    return problems


def check_tree(files: dict, repository: str = REPOSITORY) -> list[str]:
    """Read the built files back: every link is absolute, and one into the
    wiki lands on a file of the tree and, with a fragment, on an anchor there."""
    wiki_url = f'https://github.com/{repository}/wiki'
    docs = {name: Doc(text) for name, text in files.items()}
    by_key: dict[str, str] = {}
    problems: list[str] = []
    for name in files:
        stem = name[:-3] if name.endswith('.md') else name
        key = wiki_key(stem)
        if key in by_key:
            problems.append(f'{name}: on the wiki this is the same page as {by_key[key]}')
        by_key[key] = name
    for name in sorted(files):
        on_every_page = name in (SIDEBAR_FILE, FOOTER_FILE)
        for lineno, dest in docs[name].links:
            where = f'{name}:{lineno}: link to {dest!r}'
            target = dest.strip()
            if target.startswith('#'):
                frag = unquote(target[1:])
                if on_every_page:
                    problems.append(f'{where}: {name} is shown on every page, so "#…" means a different page each time')
                elif frag and frag not in docs[name].anchors:
                    problems.append(f'{where}: no heading of the published page has the anchor #{frag}')
                continue
            if target.startswith('//'):
                continue
            if not _SCHEME_RE.match(target):
                problems.append(f'{where}: a relative link was left; on the wiki it leads nowhere')
                continue
            if not target.startswith(wiki_url) or target[len(wiki_url):len(wiki_url) + 1] not in ('', '/', '#'):
                continue
            rest, _hash, frag = target[len(wiki_url):].partition('#')
            page = unquote(rest.strip('/'))
            other = (page + '.md') if page else HOME_FILE
            if '/' in page or other not in files or other in (SIDEBAR_FILE, FOOTER_FILE):
                problems.append(f'{where}: the tree has no page "{page}"')
                continue
            if frag and unquote(frag) not in docs[other].anchors:
                problems.append(f'{where}: no heading of {other} has the anchor #{unquote(frag)}')
    return problems
