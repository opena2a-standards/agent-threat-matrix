"""The "Data files" section of docs/schema.md has an entry for every JSON file in the root.

An entry is a level-three heading that is the file name in a code span, as on docs/scripts.md.
The test lists the *.json files directly in the root when it runs, so it holds no list of names
and a data file added later fails it until the section describes the file. A name that only
stands in the text of another entry is not an entry.

The section also names no root JSON file that does not exist. A name is read as one of the root
when it stands alone (``matrix.json``) or as a link from docs/ (``../matrix.json``); a path in a
folder, such as ``schema/consumer-readiness.json``, is not. Text in a fenced block is not read.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
SECTION = "## Data files"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
SECTION_END_RE = re.compile(r"^#{1,2}\s")
ENTRY_RE = re.compile(r"^### `([^`/]+\.json)`\s*$", re.MULTILINE)
ROOT_JSON_RE = re.compile(r"(?<![\w./-])(?:\.\./)?([\w.-]+\.json)(?![\w/-])")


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


def root_json_files(root):
    """The names of the *.json files directly in `root`, sorted."""
    return sorted(p.name for p in root.iterdir() if p.is_file() and p.name.endswith(".json"))


def problems(root):
    """One line for each root JSON file without an entry, and each one named that is absent."""
    section = data_files_section((root / PAGE).read_text(encoding="utf-8"))
    if section is None:
        return [f'{PAGE} has no section "{SECTION}"']
    files = root_json_files(root)
    described = set(ENTRY_RE.findall(section))
    named = set(ROOT_JSON_RE.findall(section))
    return ([f"{PAGE}: Data files has no entry for {name}" for name in files
             if name not in described]
            + [f"{PAGE}: Data files names {name}, which is not in the root"
               for name in sorted(named - set(files))])


@pytest.fixture
def tree(tmp_path):
    """A copy of the page beside an empty file for each JSON file of the root."""
    (tmp_path / "docs").mkdir()
    (tmp_path / PAGE).write_text((ROOT / PAGE).read_text(encoding="utf-8"), encoding="utf-8")
    for name in root_json_files(ROOT):
        (tmp_path / name).touch()
    return tmp_path


def test_every_root_json_file_is_described():
    assert root_json_files(ROOT), "no JSON file was found in the root"
    assert problems(ROOT) == []


def test_a_file_without_an_entry_is_reported(tree):
    (tree / "added.json").touch()
    missing = [f"{PAGE}: Data files has no entry for added.json"]
    assert problems(tree) == missing

    page = tree / PAGE
    text = page.read_text(encoding="utf-8")
    # Named before the section, in the text of another entry, in a fence and after the section.
    page.write_text(text.replace("# Schema\n", "# Schema\n\n### `added.json`\n", 1)
                    + "\nNot `added.json`.\n\n```\n### `added.json`\n```\n"
                    + "\n## Another section\n\n### `added.json`\n", encoding="utf-8")
    assert problems(tree) == missing

    page.write_text(text + "\n### `added.json`\n\nWhat it holds.\n", encoding="utf-8")
    assert problems(tree) == []


@pytest.mark.parametrize("mention", ["### `gone.json`", "See `gone.json`.", "[it](../gone.json)"])
def test_a_named_file_that_does_not_exist_is_reported(tree, mention):
    page = tree / PAGE
    page.write_text(page.read_text(encoding="utf-8") + f"\n{mention}\n", encoding="utf-8")
    assert problems(tree) == [f"{PAGE}: Data files names gone.json, which is not in the root"]


def test_a_path_in_a_folder_is_not_a_root_file(tree):
    page = tree / PAGE
    page.write_text(page.read_text(encoding="utf-8")
                    + "\n`schema/gone.json`, [it](../stix/gone.json)\n", encoding="utf-8")
    assert problems(tree) == []


def test_a_missing_section_is_reported(tree):
    page = tree / PAGE
    page.write_text(page.read_text(encoding="utf-8").replace(SECTION, "## Files"),
                    encoding="utf-8")
    assert problems(tree) == [f'{PAGE} has no section "{SECTION}"']
