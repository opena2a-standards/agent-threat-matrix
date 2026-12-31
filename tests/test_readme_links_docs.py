"""README.md links to every Markdown page directly under docs/.

docs/ has no index of its own, so the README is the only place a reader finds its pages. A
page added without a link there would be invisible while every other check stays green. This
test lists the files that match docs/*.md when it runs, so it holds no list of names, and
fails for each one that README.md does not link. The pages in the subfolders of docs/ are not
required.

A link is an inline Markdown link whose target is the page's path from the repository's root,
written as docs/<name>.md, with or without a #fragment and a title. That is the form every
link in the README has, and the form `grep -F "(docs/<name>.md" README.md` finds. A path in a
code span or in a fenced block is not a link, and neither is a URL that ends with the path.
tests/test_readme_scripts_pointer.py holds that the link to docs/scripts.md is in the
"Documentation" section; this test holds that no page is left out of the README.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
DOCS = "docs"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")


def link_re(page):
    """The pattern of an inline link to `page`, with an optional fragment and title."""
    return re.compile(r"\]\(" + re.escape(page) + r"(?:#[^)\s]*)?(?:[ \t]+[^)\n]*)?\)")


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
    """The paths of the Markdown files directly under docs/ of `root`, as docs/<name>.md."""
    return sorted(f"{DOCS}/{p.name}" for p in (root / DOCS).glob("*.md")
                  if p.is_file() and not p.name.startswith("."))


def problems(readme, root):
    """Return one line for each page of `root` that a README text does not link."""
    found = pages(root)
    if not found:
        return [f"{DOCS}/: no Markdown page to link"]
    text = prose(readme)
    return [f"README.md: no link to {page}" for page in found if not link_re(page).search(text)]


def without_links(readme, page):
    """A README text in which each link to `page` has lost its target."""
    return link_re(page).sub("]()", readme)


def page_tree(tmp_path, *names):
    """A repository in `tmp_path` whose docs/ holds an empty file for each name."""
    for name in names:
        path = tmp_path / DOCS / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return tmp_path


def test_the_readme_links_every_page_under_docs():
    assert problems(README.read_text(encoding="utf-8"), ROOT) == []


def test_the_pages_are_read_from_the_folder():
    found = pages(ROOT)
    assert found == sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / DOCS).glob("*.md"))
    assert len(found) > 1


def test_a_removed_link_is_reported_by_name():
    readme = README.read_text(encoding="utf-8")
    for page in pages(ROOT):
        assert problems(without_links(readme, page), ROOT) == [
            f"README.md: no link to {page}"], page


def test_an_added_page_is_reported_by_name(tmp_path):
    root = page_tree(tmp_path, "overview.md", "new-page.md")
    readme = "## Documentation\n\n- [Overview](docs/overview.md): the purpose\n"
    assert problems(readme, root) == ["README.md: no link to docs/new-page.md"]
    readme += "- [New page](docs/new-page.md): what the page holds\n"
    assert problems(readme, root) == []


def test_every_unlinked_page_is_reported(tmp_path):
    root = page_tree(tmp_path, "b.md", "a.md", "c.md")
    assert problems("[B](docs/b.md)\n", root) == [
        "README.md: no link to docs/a.md", "README.md: no link to docs/c.md"]


def test_a_link_with_a_fragment_or_a_title_counts(tmp_path):
    root = page_tree(tmp_path, "schema.md")
    for target in ("docs/schema.md", "docs/schema.md#checks", 'docs/schema.md "Schema"',
                   'docs/schema.md#checks "Schema"'):
        assert problems(f"See [the schema]({target}) for the checks.\n", root) == [], target


def test_a_name_without_a_link_is_refused(tmp_path):
    root = page_tree(tmp_path, "schema.md")
    for entry in ("docs/schema.md", "`docs/schema.md`", "`[Schema](docs/schema.md)`",
                  "the page:\n\n```\n[Schema](docs/schema.md)\n```",
                  "[Schema](docs/schema.md.txt)", "[Schema](docs/schema.mdx)",
                  "[Schema](docs/cna/schema.md)", "[Schema](schema.md)",
                  "[Schema](https://example.invalid/docs/schema.md)", "[Schema]()"):
        assert problems(f"- {entry}\n", root) == ["README.md: no link to docs/schema.md"], entry


def test_only_markdown_files_directly_under_docs_are_required(tmp_path):
    root = page_tree(tmp_path, "overview.md", "cna/charter.md", "figure.svg", "notes.txt",
                     ".draft.md")
    (root / DOCS / "folder.md").mkdir()
    (root / "other.md").write_text("", encoding="utf-8")
    assert pages(root) == ["docs/overview.md"]
    assert problems("[Overview](docs/overview.md)\n", root) == []


def test_a_folder_without_pages_is_refused(tmp_path):
    assert problems("# Title\n", tmp_path) == ["docs/: no Markdown page to link"]
    assert problems("# Title\n", page_tree(tmp_path, "cna/charter.md")) == [
        "docs/: no Markdown page to link"]
