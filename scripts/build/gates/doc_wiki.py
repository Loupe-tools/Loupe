"""Doc wiki gate — the pages under ``wiki/`` can be published to the Wiki tab.

The repository's GitHub wiki is a generated copy of ``wiki/``
(``scripts/build/wiki_tree.py`` builds it, ``scripts/publish_wiki.py``
pushes it on each merge to ``main``). This gate builds that copy without
writing it and fails when publishing it would fail or would leave a reader
somewhere wrong:

* a page file is not listed in ``wiki/README.md`` (the sidebar and the home
  page are that list) or not linked from the root doc that indexes its
  folder;
* two page files have the same name once the folder and the case are taken
  away, or one has a name the wiki keeps for itself;
* a page does not start with its title and breadcrumb, or one of its links
  has no place on the wiki;
* a link of the built copy that points into the wiki names a page the copy
  does not have, or an anchor that page does not have.
"""
from __future__ import annotations

from typing import Optional

from ..wiki_tree import build_tree, check_indexes, check_tree


def check_doc_wiki(root: Optional[str] = None) -> list[str]:
    tree = build_tree(root)
    problems = list(tree.problems)
    problems += check_indexes(root, tree.sources)
    if not tree.problems:
        problems += check_tree(tree.files)
    return problems
