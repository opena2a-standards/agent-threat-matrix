"""README.md links every tactic page, and each tactic page links the technique pages of its tactic.

A reader goes from the README's tactic table to a tactic page and from there to a technique
page. The pages under techniques/ are named only by id, so a tactic or technique page added
without its link would be unreachable while every other check stays green. This test holds two
rules, and lists the pages and reads matrix.json when it runs, so it holds no list of names:

- README.md links every Markdown page directly under tactics/.
- For every technique in matrix.json, the tactic page of its `tactic` links the technique's page
  under techniques/, and every page techniques/T-*.md is linked this way from one or more
  tactic pages.

A link is an inline Markdown link with a relative target, with or without a #fragment and a
title. The target is read against the folder of the page that links it, so a tactic page writes
../techniques/<id>.md where README.md writes tactics/<id>.md. A path in a code span or in a
fenced block is not a link, a URL that ends with the path is not one to the page, and neither is
a link to the folder that holds it.

scripts/check_technique_pages.py holds that each tactic page equals its rendering from
matrix.json, table of techniques included, so a tactic page that lacks a link here is mended by
that script's --fix and not by hand. That check reads the pages matrix.json names; this test
also fails for a technique page that no tactic page reaches.
"""

import json
import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TACTICS = "tactics"
TECHNIQUES = "techniques"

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


def linked_pages(text, folder=""):
    """The paths from the repository's root that the relative links of a page text lead to.

    `folder` is the folder of the page the text is read from, "" for one in the root.
    """
    paths = (target.partition("#")[0] for target in LINK_RE.findall(prose(text)))
    return {posixpath.normpath(posixpath.join(folder, path))
            for path in paths if path and "://" not in path and not path.startswith("/")}


def linked_techniques(text):
    """The ids of the technique pages that the text of a page under tactics/ links."""
    prefix, suffix = f"{TECHNIQUES}/", ".md"
    return {page[len(prefix):-len(suffix)] for page in linked_pages(text, TACTICS)
            if page.startswith(prefix) and page.endswith(suffix)
            and "/" not in page[len(prefix):]}


def readme_problems(readme, tactic_pages):
    """One line for each page name of `tactic_pages` that a README text does not link."""
    if not tactic_pages:
        return [f"{TACTICS}/: no Markdown page to link"]
    linked = linked_pages(readme)
    return [f"README.md: no link to {TACTICS}/{name}" for name in sorted(tactic_pages)
            if f"{TACTICS}/{name}" not in linked]


def tactic_problems(techniques, tactic_texts, technique_ids):
    """One line for each technique page that a tactic page should link and does not.

    `techniques` is the list of that name in matrix.json, `tactic_texts` the text of each page
    under tactics/ by the tactic's id, and `technique_ids` the ids of the pages techniques/T-*.md.
    """
    links = {tactic: linked_techniques(text) for tactic, text in tactic_texts.items()}
    lines = []
    for technique in techniques:
        tid, tactic = technique["id"], technique["tactic"]
        if tactic not in links:
            lines.append(f"{TACTICS}/{tactic}.md: no page, so no link to {TECHNIQUES}/{tid}.md")
        elif tid not in links[tactic]:
            lines.append(f"{TACTICS}/{tactic}.md: no link to {TECHNIQUES}/{tid}.md")
    reached = set().union(*links.values()) if links else set()
    lines.extend(f"{TECHNIQUES}/{tid}.md: no page under {TACTICS}/ links it"
                 for tid in sorted(technique_ids) if tid not in reached)
    return lines


def tactic_page_names(root):
    """The names of the Markdown files directly under tactics/ of `root`."""
    return sorted(p.name for p in (root / TACTICS).glob("*.md")
                  if p.is_file() and not p.name.startswith("."))


def tree_problems(root):
    """Every line the two rules give for the tree at `root`."""
    names = tactic_page_names(root)
    readme = (root / "README.md").read_text(encoding="utf-8")
    techniques = json.loads((root / "matrix.json").read_text(encoding="utf-8"))["techniques"]
    texts = {name[:-len(".md")]: (root / TACTICS / name).read_text(encoding="utf-8")
             for name in names}
    ids = [p.stem for p in (root / TECHNIQUES).glob("T-*.md") if p.is_file()]
    return readme_problems(readme, names) + tactic_problems(techniques, texts, ids)


def write_tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_the_tree_has_tactic_and_technique_pages_to_hold():
    matrix = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))
    assert tactic_page_names(ROOT), "no Markdown page under tactics/ was found"
    assert list((ROOT / TECHNIQUES).glob("T-*.md")), "no page techniques/T-*.md was found"
    assert matrix["techniques"], "matrix.json lists no technique"


def test_the_readme_links_every_tactic_page_and_each_tactic_page_links_its_techniques():
    assert tree_problems(ROOT) == []


def test_linked_techniques_reads_only_links_to_technique_pages():
    text = ("| [T-0001](../techniques/T-0001.md) | One |\n"
            "| [T-0002](../techniques/T-0002.md#description \"Two\") | Two |\n"
            "| [T-0003](./../techniques/T-0003.md) | Three |\n"
            # Each mention of T-0009 is something other than a link to techniques/T-0009.md.
            "`[Code](../techniques/T-0009.md)`, ../techniques/T-0009.md, T-0009,\n"
            "[the folder](../techniques/), [under tactics](techniques/T-0009.md),\n"
            "[deeper](../techniques/old/T-0009.md), [not Markdown](../techniques/T-0009.json),\n"
            "[from the root](/techniques/T-0009.md),\n"
            "[a URL](https://example.invalid/techniques/T-0009.md)\n\n"
            "```\n[Fenced](../techniques/T-0009.md)\n```\n")
    assert linked_techniques(text) == {"T-0001", "T-0002", "T-0003"}


def test_a_technique_link_removed_from_its_tactic_page_is_reported():
    """Each tactic page of the tree, with each one of its technique links taken out in turn."""
    matrix = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))
    texts = {name[:-len(".md")]: (ROOT / TACTICS / name).read_text(encoding="utf-8")
             for name in tactic_page_names(ROOT)}
    ids = [p.stem for p in (ROOT / TECHNIQUES).glob("T-*.md")]
    assert tactic_problems(matrix["techniques"], texts, ids) == []
    for technique in matrix["techniques"]:
        tid, tactic = technique["id"], technique["tactic"]
        link = f"[{tid}](../{TECHNIQUES}/{tid}.md)"
        assert texts[tactic].count(link) == 1, f"{TACTICS}/{tactic}.md: {link} is not there once"
        without = dict(texts, **{tactic: texts[tactic].replace(link, tid)})
        assert tactic_problems(matrix["techniques"], without, ids) == [
            f"{TACTICS}/{tactic}.md: no link to {TECHNIQUES}/{tid}.md",
            f"{TECHNIQUES}/{tid}.md: no page under {TACTICS}/ links it",
        ]


def test_a_technique_linked_only_from_another_tactic_page_is_reported():
    techniques = [{"id": "T-0001", "tactic": "first"}, {"id": "T-0002", "tactic": "second"}]
    texts = {"first": "[T-0001](../techniques/T-0001.md) [T-0002](../techniques/T-0002.md)\n",
             "second": "T-0002\n"}
    assert tactic_problems(techniques, texts, ["T-0001", "T-0002"]) == [
        "tactics/second.md: no link to techniques/T-0002.md"]
    texts["second"] = "[T-0002](../techniques/T-0002.md)\n"
    assert tactic_problems(techniques, texts, ["T-0001", "T-0002"]) == []


def test_a_technique_whose_tactic_has_no_page_is_reported():
    techniques = [{"id": "T-0001", "tactic": "missing"}]
    assert tactic_problems(techniques, {}, ["T-0001"]) == [
        "tactics/missing.md: no page, so no link to techniques/T-0001.md",
        "techniques/T-0001.md: no page under tactics/ links it"]


def test_a_tactic_link_removed_from_the_readme_is_reported():
    """The README of the tree, with the link to each tactic page taken out in turn."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    names = tactic_page_names(ROOT)
    assert readme_problems(readme, names) == []
    for name in names:
        without = re.sub(r"\[([^\]\n]*)\]\(" + re.escape(f"{TACTICS}/{name}") + r"[^)\n]*\)",
                         r"\1", readme)
        assert without != readme, f"README.md: no link to {TACTICS}/{name} to take out"
        assert readme_problems(without, names) == [f"README.md: no link to {TACTICS}/{name}"]


def test_a_readme_with_no_tactic_page_to_link_is_reported():
    assert readme_problems("[Recon](tactics/recon.md)\n", []) == [
        "tactics/: no Markdown page to link"]


def test_an_unlinked_page_in_a_tree_is_reported(tmp_path):
    files = {
        # Each mention of unlinked.md is something other than a link to tactics/unlinked.md.
        "README.md": ("| [Recon](tactics/recon.md) | 1 |\n\n"
                      "`[Code](tactics/unlinked.md)`, tactics/unlinked.md, [the folder](tactics/),\n"
                      "[a URL](https://example.invalid/tactics/unlinked.md)\n"),
        "matrix.json": json.dumps({"techniques": [{"id": "T-0001", "tactic": "recon"},
                                                  {"id": "T-0002", "tactic": "unlinked"}]}),
        "tactics/recon.md": "| [T-0001](../techniques/T-0001.md) | One |\n",
        "tactics/unlinked.md": "| T-0002 | Two |\n",
        "tactics/notes.txt": "[T-0003](../techniques/T-0003.md)\n",
        "techniques/T-0001.md": "",
        "techniques/T-0002.md": "",
        # A technique page that matrix.json does not list is still one a reader must reach.
        "techniques/T-0003.md": "",
        "techniques/README.md": "",
    }
    write_tree(tmp_path, files)
    assert tree_problems(tmp_path) == [
        "README.md: no link to tactics/unlinked.md",
        "tactics/unlinked.md: no link to techniques/T-0002.md",
        "techniques/T-0002.md: no page under tactics/ links it",
        "techniques/T-0003.md: no page under tactics/ links it",
    ]

    write_tree(tmp_path, {
        "README.md": files["README.md"] + "| [Unlinked](tactics/unlinked.md) | 2 |\n",
        "tactics/unlinked.md": ("| [T-0002](../techniques/T-0002.md) | Two |\n"
                                "| [T-0003](../techniques/T-0003.md) | Three |\n"),
    })
    assert tree_problems(tmp_path) == []
