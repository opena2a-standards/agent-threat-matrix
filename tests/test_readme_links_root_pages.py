"""README.md links to every Markdown page in the repository's root.

A reader who starts at the README should reach each page that stands next to it. This test
lists the files directly in the root whose names end in .md when it runs, so it holds no list
of names, leaves out README.md itself, and fails for each one that README.md does not link.

A link is an inline Markdown link whose target is the file's name, with or without a #fragment
and a title. A name in a code span or in a fenced block is not a link, and neither is a URL or
a path in another folder that ends with the name. tests/test_readme_links_docs.py holds the
same rule for the pages directly under docs/.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = "README.md"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")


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


def pages(root):
    """The names of the Markdown files directly in `root`, without README.md."""
    return sorted(p.name for p in root.iterdir()
                  if p.is_file() and p.name.endswith(".md") and p.name != README)


def unlinked_pages(root):
    """The names of the Markdown files directly in `root` that its README.md does not link."""
    text = prose((root / README).read_text(encoding="utf-8"))
    return [name for name in pages(root)
            if not re.search(r"\]\(" + re.escape(name) + r"(?:#[^)\s]*)?(?:[ \t]+[^)\n]*)?\)", text)]


def test_the_readme_links_every_page_in_the_root():
    assert pages(ROOT), "no Markdown page next to README.md was found"
    assert unlinked_pages(ROOT) == []


def test_an_unlinked_page_is_reported(tmp_path):
    for name in ("LINKED.md", "ANCHORED.md", "UNLINKED.md", "notes.txt", "docs/overview.md"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("", encoding="utf-8")
    readme = tmp_path / README
    # Each mention of UNLINKED.md is something other than a link to the page in the root.
    text = ("# Title\n\n"
            "- [Linked](LINKED.md): a link to the page\n"
            "- [Anchored](ANCHORED.md#part): a link to a part of the page\n"
            "- UNLINKED.md and `[Unlinked](UNLINKED.md)`: the name and a code span\n"
            "- [Elsewhere](docs/UNLINKED.md) and [a URL](https://example.invalid/UNLINKED.md)\n\n"
            "```\n[Unlinked](UNLINKED.md)\n```\n")
    readme.write_text(text, encoding="utf-8")
    assert unlinked_pages(tmp_path) == ["UNLINKED.md"]

    readme.write_text(text + "\n[Unlinked](UNLINKED.md)\n", encoding="utf-8")
    assert unlinked_pages(tmp_path) == []
