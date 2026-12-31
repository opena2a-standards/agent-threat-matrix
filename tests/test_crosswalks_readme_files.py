"""The "Data files" section of crosswalks/README.md has an entry for every JSON file beside it.

An entry is a level-three heading that is the file name in a code span, as in docs/schema.md.
The test lists the *.json files directly under crosswalks/ when it runs, so it holds no list of
names and a data file added later fails it until the section describes the file. A name that only
stands in the text, or in a fenced block, is not an entry.

The page also names no JSON file of crosswalks/ that does not exist. The whole page is read for
this, fenced blocks included. A name is read as one of crosswalks/ when it follows that folder
(``crosswalks/review.json``) or stands alone (``review.json``), unless a file of that name is in
the root or under vendor/, as ``matrix.json`` and ``VENDOR.json`` are. A path in another folder
and a pattern such as ``<key>-release.json`` are not read.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FOLDER = "crosswalks"
PAGE = "crosswalks/README.md"
SECTION = "## Data files"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
SECTION_END_RE = re.compile(r"^#{1,2}\s")
ENTRY_RE = re.compile(r"^### `([^`/]+\.json)`\s*$", re.MULTILINE)
JSON_RE = re.compile(r"(?<![\w./<>-])(?:\./|((?:\.\./)?crosswalks/))?([\w.-]+\.json)(?![\w/-]|\.\w)")


def data_files_section(text):
    """The text of the "Data files" section outside fenced blocks, or None when it is absent."""
    found, fence = None, None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
        elif m:
            fence = m.group(1)
        elif found is None:
            if line.rstrip() == SECTION:
                found = []
        elif SECTION_END_RE.match(line):
            break
        else:
            found.append(line)
    return None if found is None else "\n".join(found)


def json_files(folder):
    """The names of the *.json files directly in `folder`, sorted."""
    return sorted(p.name for p in folder.iterdir() if p.is_file() and p.name.endswith(".json"))


def files_elsewhere(root):
    """The *.json files in the root and under vendor/, which the page may name alone."""
    return [root / name for name in json_files(root)] + sorted((root / "vendor").rglob("*.json"))


def problems(root):
    """One line for each JSON file without an entry, and each one named that is absent."""
    text = (root / PAGE).read_text(encoding="utf-8")
    section = data_files_section(text)
    if section is None:
        return [f'{PAGE} has no section "{SECTION}"']
    files = json_files(root / FOLDER)
    described = set(ENTRY_RE.findall(section))
    elsewhere = {p.name for p in files_elsewhere(root)}
    named = {name for folder, name in JSON_RE.findall(text) if folder or name not in elsewhere}
    return ([f"{PAGE}: Data files has no entry for {name}" for name in files
             if name not in described]
            + [f"{PAGE} names {name}, which is not in {FOLDER}/"
               for name in sorted(named - set(files))])


@pytest.fixture
def tree(tmp_path):
    """A copy of the page beside an empty file for each JSON file the test looks up."""
    for path in [ROOT / FOLDER / name for name in json_files(ROOT / FOLDER)] + files_elsewhere(ROOT):
        copy = tmp_path / path.relative_to(ROOT)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.touch()
    (tmp_path / PAGE).write_text((ROOT / PAGE).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path


def append(tree, text):
    with (tree / PAGE).open("a", encoding="utf-8") as page:
        page.write(text)


def test_every_crosswalks_json_file_is_described():
    assert json_files(ROOT / FOLDER), f"no JSON file was found in {FOLDER}/"
    assert problems(ROOT) == []


def test_a_file_without_an_entry_is_reported(tree):
    (tree / FOLDER / "added.json").touch()
    missing = [f"{PAGE}: Data files has no entry for added.json"]
    assert problems(tree) == missing

    # Named in the text and in a fence of the section, and as a heading of another section.
    page = tree / PAGE
    text = page.read_text(encoding="utf-8")
    page.write_text(text.replace(SECTION + "\n", SECTION + "\n\nNot `added.json`.\n\n"
                                 "```\n### `added.json`\n```\n", 1)
                    + "\n### `added.json`\n", encoding="utf-8")
    assert problems(tree) == missing

    page.write_text(text.replace(SECTION + "\n", SECTION + "\n\n### `added.json`\n\nIt.\n", 1),
                    encoding="utf-8")
    assert problems(tree) == []


def test_a_removed_file_the_page_still_names_is_reported(tree):
    (tree / FOLDER / "review.json").unlink()
    assert problems(tree) == [f"{PAGE} names review.json, which is not in {FOLDER}/"]


@pytest.mark.parametrize("mention", [
    "### `gone.json`", "See gone.json.", "[it](gone.json)", "[it](./gone.json)",
    "`crosswalks/gone.json`", "[it](../crosswalks/gone.json)",
    "```sh\njq . crosswalks/gone.json\n```"])
def test_a_named_file_that_does_not_exist_is_reported(tree, mention):
    append(tree, f"\n{mention}\n")
    assert problems(tree) == [f"{PAGE} names gone.json, which is not in {FOLDER}/"]


def test_a_root_file_named_under_crosswalks_is_reported(tree):
    append(tree, "\n`crosswalks/matrix.json`\n")
    assert problems(tree) == [f"{PAGE} names matrix.json, which is not in {FOLDER}/"]


def test_a_file_of_another_folder_or_a_pattern_is_not_read(tree):
    append(tree, "\n`mappings/gone.json`, [it](../gone.json), `vendor/a/crosswalks/gone.json`, "
                 "`<key>-gone.json`, `gone-<release>.json`, `matrix.json`, `VENDOR.json`\n")
    assert problems(tree) == []


def test_a_missing_section_is_reported(tree):
    page = tree / PAGE
    page.write_text(page.read_text(encoding="utf-8").replace(SECTION + "\n", "## Files\n"),
                    encoding="utf-8")
    assert problems(tree) == [f'{PAGE} has no section "{SECTION}"']
