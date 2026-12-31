"""README.md or a page directly under docs/ links to every page of cross-references/ and crosswalks/.

A reader who starts at the README should reach each Markdown page of these two folders by a
link. This test lists the .md files directly under them when it runs, so it holds no list of
names, and fails for each one that neither README.md nor a .md file directly under docs/ links.
tests/test_readme_links_docs.py holds that README.md links every one of those docs/ pages.

A link is an inline Markdown link with a relative target, with or without a #fragment and a
title. The target is read against the folder of the file that links it, so a page under docs/
writes ../crosswalks/<name>.md where README.md writes crosswalks/<name>.md. A path in a code
span or in a fenced block is not a link, a URL that ends with the path is not one to the page,
and neither is a link to the folder that holds it.
"""

import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOLDERS = ("cross-references", "crosswalks")

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
LINK_RE = re.compile(r"\]\(([^)\s]+)(?:[ \t]+[^)\n]*)?\)")


def prose(text):
    """A Markdown text without its fenced code blocks, with each code span replaced by a space."""
    lines, fence = [], None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
        elif m:
            fence = m.group(1)
        else:
            lines.append(CODE_SPAN_RE.sub(" ", line))
    return "\n".join(lines)


def markdown_files(root, folder):
    """The paths from `root` of the .md files directly under `folder`, sorted."""
    return sorted(f"{folder}/{p.name}" for p in (root / folder).iterdir()
                  if p.is_file() and p.name.endswith(".md"))


def link_targets(root, source):
    """The paths from `root` that the relative links of the file `source` lead to."""
    text = prose((root / source).read_text(encoding="utf-8"))
    paths = (target.partition("#")[0] for target in LINK_RE.findall(text))
    return {posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
            for path in paths if path and "://" not in path}


def unlinked_pages(root):
    """The pages of the two folders that neither README.md nor a page under docs/ links."""
    linked = set()
    for source in ["README.md", *markdown_files(root, "docs")]:
        linked |= link_targets(root, source)
    return [page for folder in FOLDERS for page in markdown_files(root, folder)
            if page not in linked]


def test_every_page_is_linked_from_the_readme_or_a_docs_page():
    for folder in FOLDERS:
        assert markdown_files(ROOT, folder), f"no Markdown page under {folder}/ was found"
    assert unlinked_pages(ROOT) == []


def test_an_unlinked_page_is_reported(tmp_path):
    files = {
        "README.md": "[From the README](cross-references/linked.md)\n",
        # Each mention of unlinked.md is something other than a link to crosswalks/unlinked.md.
        "docs/overview.md": ("[From docs](../crosswalks/linked.md#part)\n\n"
                             "`[Code](../crosswalks/unlinked.md)`, ../crosswalks/unlinked.md,\n"
                             "[the folder](../crosswalks/), [under docs](crosswalks/unlinked.md),\n"
                             "[a URL](https://example.invalid/crosswalks/unlinked.md)\n\n"
                             "```\n[Fenced](../crosswalks/unlinked.md)\n```\n"),
        # A page deeper under docs/ is not one of the pages a link is read from.
        "docs/cna/charter.md": "[Deeper](../../crosswalks/unlinked.md)\n",
        "cross-references/linked.md": "[A sibling](../crosswalks/unlinked.md)\n",
        "crosswalks/linked.md": "",
        "crosswalks/unlinked.md": "",
        "crosswalks/release.json": "{}\n",
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert unlinked_pages(tmp_path) == ["crosswalks/unlinked.md"]

    (tmp_path / "README.md").write_text(
        files["README.md"] + "[Now linked](crosswalks/unlinked.md)\n", encoding="utf-8")
    assert unlinked_pages(tmp_path) == []
