#!/usr/bin/env python3
"""Publish the pages under wiki/ to the repository's Wiki tab.

    python3 scripts/publish_wiki.py                    # build and check, write nothing
    python3 scripts/publish_wiki.py --out DIR          # write the files of the Wiki tab into DIR
    python3 scripts/publish_wiki.py --sync CLONE       # replace the content of a clone of the wiki repository
    python3 scripts/publish_wiki.py --sync CLONE --push

The pages are edited in the repository; the Wiki tab is a copy of them
(``scripts/build/wiki_tree.py`` says what the copy looks like). A link
that has no place on the wiki stops the run: nothing is written.

``--sync`` takes a clone of ``<repository>.wiki.git``. Whatever the clone
holds is replaced by the built files, so a page that is no longer built
disappears; when that changes nothing, nothing is committed. The commit
names the source commit: the last one that changed what the copy is built
from (``INPUTS`` in ``wiki_tree.py``), which is also what the footer of the
wiki names. ``--push`` first moves the clone to the tip of its remote
branch, and pushes the result. Without ``--push`` no network is used.

Standard library and git only.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from build.wiki_tree import INPUTS, REPOSITORY, build_tree, check_tree  # noqa: E402

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SHA_RE = re.compile(r'[0-9a-f]{40}\Z')
_WIKI_REMOTE_RE = re.compile(r'\.wiki(?:\.git)?/?\Z')


class PublishError(Exception):
    pass


def _git(cwd: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(['git', '-C', cwd, *args], capture_output=True, text=True, check=False)
    except OSError as err:
        raise PublishError(f'git cannot be run ({err.strerror or err})')
    if check and proc.returncode != 0:
        said = (proc.stderr or proc.stdout).strip()
        raise PublishError(f'git {" ".join(args)} failed in {cwd}:\n{said}')
    return proc


def source_commit(root: str) -> tuple[Optional[str], Optional[str]]:
    """(commit, note): the last commit that changed what the wiki is built from.

    None when `root` is not a git checkout. The note says when the commit
    does not describe the files as they are on disk.
    """
    if not os.path.exists(os.path.join(root, '.git')):
        return None, None
    try:
        shallow = _git(root, 'rev-parse', '--is-shallow-repository').stdout.strip() == 'true'
        # A shallow clone does not know which commit last changed a path.
        args = ['rev-parse', 'HEAD'] if shallow else ['log', '-1', '--format=%H', '--', *INPUTS]
        commit = _git(root, *args).stdout.strip()
        dirty = _git(root, 'status', '--porcelain', '--', *INPUTS).stdout.strip()
    except PublishError:
        return None, None
    if not _SHA_RE.match(commit):
        return None, None
    note = None
    if dirty:
        note = ('uncommitted changes under ' + ', '.join(INPUTS)
                + f': the built files are not those of {commit[:12]}')
    return commit, note


def write_tree(files: dict, out: str) -> None:
    """Write the files into `out`: a new folder, an empty one, or a previous output."""
    if os.path.lexists(out):
        if not os.path.isdir(out) or os.path.islink(out):
            raise PublishError(f'{out} is not a folder')
        held = sorted(os.listdir(out))
        ours = all(n.endswith('.md') and os.path.isfile(os.path.join(out, n))
                   and not os.path.islink(os.path.join(out, n)) for n in held)
        if held and not (ours and '_Footer.md' in held):
            raise PublishError(
                f'{out} holds files that are not a previous output of this script; '
                f'give a new or empty folder'
            )
        for n in held:
            os.remove(os.path.join(out, n))
    else:
        os.makedirs(out)
    _write(files, out)


def _write(files: dict, folder: str) -> None:
    for name in sorted(files):
        with open(os.path.join(folder, name), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(files[name])


def sync(files: dict, clone: str, commit: str, repository: str, push: bool, root: str) -> str:
    """Make a clone of the wiki repository hold exactly `files`. Returns what was done."""
    clone = os.path.realpath(clone)
    if not os.path.isdir(os.path.join(clone, '.git')):
        raise PublishError(f'{clone} is not a clone of the wiki repository (git clone <repository>.wiki.git)')
    if clone == os.path.realpath(root):
        raise PublishError(f'{clone} is the checkout the wiki is built from')
    origin = _git(clone, 'remote', 'get-url', 'origin').stdout.strip()
    if not _WIKI_REMOTE_RE.search(origin):
        raise PublishError(
            f'{clone}: its origin is {origin}, not a wiki repository (…/NAME.wiki.git); '
            f'its content would be replaced'
        )
    branch = _git(clone, 'symbolic-ref', '--short', 'HEAD').stdout.strip()
    if push:
        # The content is replaced whatever the clone holds: start from the remote's tip.
        _git(clone, 'fetch', '--quiet', 'origin', branch)
        _git(clone, 'reset', '--quiet', '--hard', 'FETCH_HEAD')
    for name in os.listdir(clone):
        if name == '.git':
            continue
        path = os.path.join(clone, name)
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    _write(files, clone)
    _git(clone, 'add', '--all')
    changed = _git(clone, 'diff', '--cached', '--quiet', check=False).returncode != 0
    if changed:
        stat = _git(clone, 'diff', '--cached', '--shortstat').stdout.strip()
        message = (
            f'Publish wiki/ at {commit}\n\n'
            f'Generated by scripts/publish_wiki.py from\n'
            f'https://github.com/{repository}/tree/{commit}/wiki\n'
        )
        _git(clone, 'commit', '--quiet', '-m', message)
        done = f'committed ({stat})'
    else:
        done = 'nothing changed, nothing committed'
    if push:
        _git(clone, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{branch}')
        done += f'; pushed to {branch}'
    return done


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description='Build the Wiki tab from wiki/ and, when asked, publish it.')
    ap.add_argument('--out', metavar='DIR', help='write the files into this folder')
    ap.add_argument('--sync', metavar='CLONE', help='replace the content of this clone of the wiki repository')
    ap.add_argument('--push', action='store_true', help='with --sync: push the clone')
    ap.add_argument('--root', default=_REPO, help='the checkout to build from (default: this one)')
    ap.add_argument('--commit', metavar='SHA', help='the source commit to name (default: asked of git)')
    ap.add_argument('--repository', default=REPOSITORY, metavar='OWNER/NAME',
                    help=f'the GitHub repository the links point at (default: {REPOSITORY})')
    args = ap.parse_args(argv)
    if args.push and not args.sync:
        ap.error('--push needs --sync CLONE')
    if args.out and args.sync:
        ap.error('--out and --sync are two runs')
    root = os.path.abspath(args.root)

    commit, note = args.commit, None
    if commit is None:
        commit, note = source_commit(root)
    elif not _SHA_RE.match(commit):
        ap.error('--commit takes a full commit id (40 hex digits)')
    if args.sync and (commit is None or note):
        print(f'FAIL  {note or "the source commit is not known (not a git checkout)"}; '
              f'commit first, or name the commit with --commit', file=sys.stderr)
        return 1

    tree = build_tree(root, commit, args.repository)
    problems = tree.problems or check_tree(tree.files, args.repository)
    if problems:
        print(f'FAIL  the Wiki tab cannot be built from wiki/: {len(problems)} problem(s); nothing written',
              file=sys.stderr)
        for p in problems:
            print(f'  • {p}', file=sys.stderr)
        return 1
    what = f'{len(tree.pages)} pages, {len(tree.files)} files, source commit {commit[:12] if commit else "unknown"}'
    if note:
        print(f'NOTE  {note}')
    try:
        if args.out:
            write_tree(tree.files, args.out)
            print(f'OK    {what}: written to {args.out}')
        elif args.sync:
            done = sync(tree.files, args.sync, commit, args.repository, args.push, root)
            print(f'OK    {what}: {done}')
        else:
            print(f'OK    {what}: builds (nothing written; --out DIR or --sync CLONE)')
    except PublishError as err:
        print(f'FAIL  {err}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
