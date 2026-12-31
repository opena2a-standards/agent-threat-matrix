"""Every technique page links the page of its tactic.

tests/test_tactic_technique_links.py holds the way down: README.md links every tactic page and
each tactic page links the technique pages of its tactic. This test holds the way up. A reader
who opens a page under techniques/ from a citation or a search reaches the page of that
technique's tactic in one click, since for every technique in matrix.json the page
techniques/<id>.md links the page under tactics/ of the tactic its `tactic` field names, and
that page exists.

The page of a tactic is found the way that test finds it: the pages directly under tactics/ are
listed when the test runs, and the page of a tactic is the one named by the tactic's id. A link
is read by that test's `linked_pages`, so it is an inline Markdown link with a relative target,
read against techniques/, where a page writes ../tactics/<id>.md. A path in a code span or in a
fenced block is not a link, and neither is a URL that ends with the path.

A page techniques/T-*.md of a technique that matrix.json does not list fails too: no tactic is
given for it, so nothing says which page it should link.

scripts/check_technique_pages.py holds that each page carries the line
``- Tactic: [<id>](../tactics/<id>.md)`` once under References, and its --fix rewrites a line
that differs from matrix.json, so a link this test finds wrong is mended by that script and one
it finds missing is written by hand in that form. That check compares a line of text; this test
reads the link and requires the file it leads to.
"""

import json
import re
from pathlib import Path

import pytest

from test_tactic_technique_links import TACTICS, TECHNIQUES, linked_pages, tactic_page_names

ROOT = Path(__file__).resolve().parent.parent
MATRIX_TECHNIQUES = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))["techniques"]


def tactic_pages(root):
    """The path from `root` of each page directly under its tactics/, by the tactic's id."""
    return {name[:-len(".md")]: f"{TACTICS}/{name}" for name in tactic_page_names(root)}


def linked_tactic_pages(text):
    """The paths under tactics/ that the text of a page under techniques/ links."""
    return {page for page in linked_pages(text, TECHNIQUES) if page.startswith(f"{TACTICS}/")}


def page_problems(tid, tactic, text, pages):
    """The lines that say why the page text of a technique does not lead to its tactic's page.

    `tactic` is the technique's `tactic` in matrix.json and `pages` what `tactic_pages` gives.
    """
    where = f"{TECHNIQUES}/{tid}.md"
    if tactic not in pages:
        return [f"{where}: its tactic {tactic} has no page under {TACTICS}/"]
    linked = linked_tactic_pages(text)
    if pages[tactic] in linked:
        return []
    if linked:
        return [f"{where}: no link to {pages[tactic]}, it links {', '.join(sorted(linked))}"]
    return [f"{where}: no link to {pages[tactic]}"]


def tree_problems(root):
    """Every line the rule gives for the tree at `root`."""
    techniques = json.loads((root / "matrix.json").read_text(encoding="utf-8"))["techniques"]
    pages = tactic_pages(root)
    lines = []
    for technique in techniques:
        tid = technique["id"]
        path = root / TECHNIQUES / f"{tid}.md"
        if not path.is_file():
            lines.append(f"{TECHNIQUES}/{tid}.md: no page, so no link to the page of its tactic")
        else:
            lines.extend(page_problems(tid, technique["tactic"],
                                       path.read_text(encoding="utf-8"), pages))
    listed = {technique["id"] for technique in techniques}
    lines.extend(f"{TECHNIQUES}/{p.name}: matrix.json lists no such technique, so no tactic"
                 for p in sorted((root / TECHNIQUES).glob("T-*.md"))
                 if p.is_file() and p.stem not in listed)
    return lines


def without_links_to(text, target):
    """A page text with each link whose target is `target` replaced by the link's text."""
    return re.sub(r"\[([^\]\n]*)\]\(" + re.escape(target) + r"[^)\n]*\)", r"\1", text)


def write_tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_the_tree_has_technique_and_tactic_pages_to_hold():
    assert MATRIX_TECHNIQUES, "matrix.json lists no technique"
    assert list((ROOT / TECHNIQUES).glob("T-*.md")), "no page techniques/T-*.md was found"
    assert tactic_pages(ROOT), "no Markdown page under tactics/ was found"


@pytest.mark.parametrize("technique", MATRIX_TECHNIQUES, ids=[t["id"] for t in MATRIX_TECHNIQUES])
def test_the_page_of_a_technique_links_the_page_of_its_tactic(technique):
    tid, tactic = technique["id"], technique["tactic"]
    text = (ROOT / TECHNIQUES / f"{tid}.md").read_text(encoding="utf-8")
    assert page_problems(tid, tactic, text, tactic_pages(ROOT)) == []
    assert (ROOT / TACTICS / f"{tactic}.md").is_file()


def test_every_technique_page_of_the_tree_links_the_page_of_its_tactic():
    assert tree_problems(ROOT) == []


def test_linked_tactic_pages_reads_only_links_to_pages_under_tactics():
    text = ("- Tactic: [impact](../tactics/impact.md)\n"
            "- See [collection](../tactics/collection.md#techniques \"Collection\")\n"
            "- Family: [A2A-EXPOSE](../attack-classes/A2A-EXPOSE.md), [T-0001](T-0001.md)\n"
            # Each mention of persistence is something other than a link to its page.
            "`[Code](../tactics/persistence.md)`, ../tactics/persistence.md, persistence,\n"
            "[under techniques](tactics/persistence.md), [from the root](/tactics/persistence.md),\n"
            "[a URL](https://example.invalid/tactics/persistence.md)\n\n"
            "```\n- Tactic: [persistence](../tactics/persistence.md)\n```\n")
    assert linked_tactic_pages(text) == {"tactics/impact.md", "tactics/collection.md"}


def test_a_tactic_link_removed_from_a_technique_page_is_reported():
    """Each technique page of the tree, with the link to its tactic's page taken out."""
    pages = tactic_pages(ROOT)
    for technique in MATRIX_TECHNIQUES:
        tid, tactic = technique["id"], technique["tactic"]
        text = (ROOT / TECHNIQUES / f"{tid}.md").read_text(encoding="utf-8")
        without = without_links_to(text, f"../{TACTICS}/{tactic}.md")
        assert without != text, f"{TECHNIQUES}/{tid}.md: no link to its tactic to take out"
        assert page_problems(tid, tactic, without, pages) == [
            f"{TECHNIQUES}/{tid}.md: no link to {TACTICS}/{tactic}.md"]


def test_a_link_to_the_page_of_another_tactic_is_reported():
    """Each technique page of the tree, with its tactic link pointed at another tactic's page."""
    pages = tactic_pages(ROOT)
    assert len(pages) > 1, "one tactic page is too few to link another"
    for technique in MATRIX_TECHNIQUES:
        tid, tactic = technique["id"], technique["tactic"]
        other = next(name for name in sorted(pages) if name != tactic)
        text = (ROOT / TECHNIQUES / f"{tid}.md").read_text(encoding="utf-8")
        link = f"](../{TACTICS}/{tactic}.md)"
        assert link in text, f"{TECHNIQUES}/{tid}.md: no link {link} to point elsewhere"
        wrong = text.replace(link, f"](../{TACTICS}/{other}.md)")
        assert page_problems(tid, tactic, wrong, pages) == [
            f"{TECHNIQUES}/{tid}.md: no link to {TACTICS}/{tactic}.md, "
            f"it links {TACTICS}/{other}.md"]


def test_a_link_to_another_tactic_beside_the_one_to_its_own_is_no_fault():
    pages = {"first": "tactics/first.md", "second": "tactics/second.md"}
    text = "- Tactic: [first](../tactics/first.md)\n\nSee also [second](../tactics/second.md).\n"
    assert page_problems("T-0001", "first", text, pages) == []
    assert page_problems("T-0001", "second", text, pages) == []


def test_a_link_to_a_tactic_page_that_does_not_exist_is_reported():
    text = "- Tactic: [missing](../tactics/missing.md)\n"
    assert page_problems("T-0001", "missing", text, {"first": "tactics/first.md"}) == [
        "techniques/T-0001.md: its tactic missing has no page under tactics/"]


def test_a_faulty_page_in_a_tree_is_reported(tmp_path):
    techniques = [{"id": f"T-000{n}", "tactic": tactic} for n, tactic in enumerate(
        ["recon", "recon", "impact", "impact", "gone", "recon"], start=1)]
    files = {
        "matrix.json": json.dumps({"techniques": techniques}),
        "tactics/recon.md": "| [T-0001](../techniques/T-0001.md) | One |\n",
        "tactics/impact.md": "",
        "tactics/gone.txt": "",
        "techniques/T-0001.md": "- Tactic: [recon](../tactics/recon.md)\n",
        # The line is there, without the link.
        "techniques/T-0002.md": "**Tactic:** recon\n\n- Tactic: recon, `../tactics/recon.md`\n",
        # A link to the page of another tactic.
        "techniques/T-0003.md": "- Tactic: [impact](../tactics/recon.md)\n",
        # A link written as one from the root, which leads to techniques/tactics/impact.md.
        "techniques/T-0004.md": "- Tactic: [impact](tactics/impact.md)\n",
        # A link to a page that does not exist; T-0006 has no page at all.
        "techniques/T-0005.md": "- Tactic: [gone](../tactics/gone.md)\n",
        # A page of a technique matrix.json does not list.
        "techniques/T-0007.md": "- Tactic: [recon](../tactics/recon.md)\n",
        "techniques/README.md": "",
    }
    write_tree(tmp_path, files)
    assert tree_problems(tmp_path) == [
        "techniques/T-0002.md: no link to tactics/recon.md",
        "techniques/T-0003.md: no link to tactics/impact.md, it links tactics/recon.md",
        "techniques/T-0004.md: no link to tactics/impact.md",
        "techniques/T-0005.md: its tactic gone has no page under tactics/",
        "techniques/T-0006.md: no page, so no link to the page of its tactic",
        "techniques/T-0007.md: matrix.json lists no such technique, so no tactic",
    ]

    write_tree(tmp_path, {
        "matrix.json": json.dumps({"techniques": techniques
                                   + [{"id": "T-0007", "tactic": "recon"}]}),
        "tactics/gone.md": "",
        "techniques/T-0002.md": "- Tactic: [recon](../tactics/recon.md)\n",
        "techniques/T-0003.md": "- Tactic: [impact](../tactics/impact.md#techniques)\n",
        "techniques/T-0004.md": "- Tactic: [impact](./../tactics/impact.md \"Impact\")\n",
        "techniques/T-0006.md": "- Tactic: [recon](../tactics/recon.md)\n",
    })
    assert tree_problems(tmp_path) == []
