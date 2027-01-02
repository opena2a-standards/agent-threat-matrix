"""The "Consumer readiness" section of docs/schema.md names schema/consumer-readiness.json and
every key the file holds.

The file is not a JSON Schema, so what it declares is its keys. The test reads them from the
file when it runs, at the top level and in every object below it, so it holds no list of names:
a key added to the file, at the top or in an entry of ``consumers``, fails it until the section
names the key in a code span. Only that section is read, since elsewhere on the page `name` and
`note` are fields of a technique or of another file, and a mention there does not name the key
of this file. The section also names the file by its path in a code span, and a file in which
no key is found is a failure too.

A key that several entries hold, such as `name`, is one name: the test holds the section to the
name, not to the entry it stands in.

tests/test_schema_doc_evidence_sources_fields.py holds the same for the fields of
evidence-sources.json, and tests/test_schema_doc_technique_fields.py and
tests/test_schema_doc_top_level_fields.py for those of matrix.json.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
FILE_NAME = "schema/consumer-readiness.json"
SECTION = "## Consumer readiness"

SECTION_RE = re.compile(rf"^{re.escape(SECTION)}[ \t]*\n(.*?)(?=^#{{1,2}} |\Z)",
                        re.MULTILINE | re.DOTALL)
CODE_RE = re.compile(r"`([^`\n]+)`")

NO_KEY = f"{FILE_NAME}: no key was found"
NO_SECTION = f'{PAGE} has no section "{SECTION}"'
NO_PATH = f"{PAGE}: Consumer readiness does not name {FILE_NAME}"


def declared_keys(data):
    """The keys of the file's object and of every object below it, each once, in the order met."""
    names = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key not in names:
                    names.append(key)
                walk(value)
        elif isinstance(node, list):
            for member in node:
                walk(member)

    walk(data)
    return names


def unnamed(name):
    return f"{PAGE}: Consumer readiness does not name {name}, which {FILE_NAME} holds"


def problems(page, data):
    """One line for the path and for each key that the section does not name in a code span."""
    declared = declared_keys(data)
    if not declared:
        return [NO_KEY]
    section = SECTION_RE.search(page)
    if not section:
        return [NO_SECTION]
    named = set(CODE_RE.findall(section.group(1)))
    path = [] if FILE_NAME in named else [NO_PATH]
    return path + [unnamed(name) for name in declared if name not in named]


@pytest.fixture(scope="module")
def page():
    return (ROOT / PAGE).read_text(encoding="utf-8")


@pytest.fixture
def data():
    return json.loads((ROOT / FILE_NAME).read_text(encoding="utf-8"))


def test_the_page_names_the_file_and_every_key(page, data):
    assert problems(page, data) == []


def test_the_keys_of_the_entries_are_read(data):
    """The walk reaches past the top level, so the test above is about more than three names."""
    declared = declared_keys(data)
    assert len(declared) == len(set(declared))
    assert set(data) < set(declared)
    assert data["consumers"]
    for consumer in data["consumers"]:
        assert consumer and set(consumer) <= set(declared)


def test_each_key_the_section_leaves_out_is_reported(page, data):
    for name in declared_keys(data):
        # The name without its code span in the section; any mention elsewhere stays.
        without = SECTION_RE.sub(lambda m: m.group(0).replace(f"`{name}`", name), page)
        assert problems(without, data) == [unnamed(name)]
        # The name gone from the whole page.
        assert problems(page.replace(f"`{name}`", ""), data) == [unnamed(name)]


def test_a_section_that_does_not_name_the_path_is_reported(page, data):
    # The path without its code span in the section; the mention earlier on the page stays.
    without = SECTION_RE.sub(lambda m: m.group(0).replace(f"`{FILE_NAME}`", FILE_NAME), page)
    assert f"`{FILE_NAME}`" in without
    assert problems(without, data) == [NO_PATH]
    # The path gone from the whole page.
    assert problems(page.replace(f"`{FILE_NAME}`", ""), data) == [NO_PATH]
    # The file name without its folder is not the path.
    bare = page.replace(f"`{FILE_NAME}`", "`consumer-readiness.json`")
    assert problems(bare, data) == [NO_PATH]


def test_a_key_added_anywhere_in_the_file_is_reported(page, data):
    elsewhere = page + "\n## Another section\n\n- `added`: text.\n"
    original = json.dumps(data)
    # At the top level.
    changed = json.loads(original)
    changed["added"] = True
    assert problems(elsewhere, changed) == [unnamed("added")]
    # In one entry of `consumers`, whichever it is.
    for index in range(len(data["consumers"])):
        changed = json.loads(original)
        changed["consumers"][index]["added"] = "text"
        assert problems(elsewhere, changed) == [unnamed("added")], index
    # In an object inside an entry, and in an object inside a new top-level key.
    changed = json.loads(original)
    changed["consumers"][-1]["since"] = {"release": "text"}
    changed["gate"] = [{"inner": {"innermost": 1}}]
    assert problems(page, changed) == [unnamed("since"), unnamed("release"), unnamed("gate"),
                                       unnamed("inner"), unnamed("innermost")]


def test_a_value_is_not_a_key(page, data):
    # A string that reads like a key, or like JSON, declares nothing.
    data["note"] = "added"
    data["consumers"][0]["name"] = '{"added": true}'
    data["consumers"][0]["accepts"] = ["added", 1, None]
    assert problems(page, data) == []


def test_a_file_without_keys_is_reported(page):
    for empty in ({}, [], [[], {}], "subTechniques", None):
        assert problems(page, empty) == [NO_KEY], empty


def test_a_missing_section_is_reported(page, data):
    assert problems(page.replace(SECTION, "## Readiness", 1), data) == [NO_SECTION]
    # A heading of another level is not the section.
    assert problems(page.replace(SECTION, "#" + SECTION, 1), data) == [NO_SECTION]
