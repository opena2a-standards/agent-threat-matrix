"""The `matrix.json` entry of docs/schema.md names every top-level field the schema declares.

The test reads the top-level ``properties`` of schema/threat-matrix-v1.2.schema.json when it
runs, so it holds no list of names: a property added to the schema fails it until the entry names
the property in a code span. Only the entry under "### `matrix.json`" is read, since elsewhere on
the page `name`, `version` and `dataSources` are also fields of a technique or of another file,
and a mention there does not name the top-level field. A schema in which no top-level property is
found is a failure too.

tests/test_schema_doc_technique_fields.py holds the same for the fields of a technique.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
SCHEMA_NAME = "schema/threat-matrix-v1.2.schema.json"
ENTRY = "### `matrix.json`"

ENTRY_RE = re.compile(rf"^{re.escape(ENTRY)}[ \t]*\n(.*?)(?=^#{{1,3}} |\Z)",
                      re.MULTILINE | re.DOTALL)
CODE_RE = re.compile(r"`([^`\n]+)`")


def unnamed(name):
    return f"{PAGE}: the matrix.json entry does not name {name}, which {SCHEMA_NAME} declares"


def problems(page, schema):
    """One line for each declared top-level field the entry does not name in a code span."""
    declared = list(schema.get("properties", {}))
    if not declared:
        return [f"{SCHEMA_NAME}: no top-level property was found"]
    entry = ENTRY_RE.search(page)
    if not entry:
        return [f'{PAGE} has no entry "{ENTRY}"']
    named = set(CODE_RE.findall(entry.group(1)))
    return [unnamed(name) for name in declared if name not in named]


@pytest.fixture(scope="module")
def page():
    return (ROOT / PAGE).read_text(encoding="utf-8")


@pytest.fixture
def schema():
    return json.loads((ROOT / SCHEMA_NAME).read_text(encoding="utf-8"))


def test_the_page_names_every_top_level_field(page, schema):
    assert problems(page, schema) == []


def test_each_field_the_entry_leaves_out_is_reported(page, schema):
    for name in schema["properties"]:
        # The name without its code span in the entry; any mention elsewhere stays.
        without = ENTRY_RE.sub(lambda m: m.group(0).replace(f"`{name}`", name), page)
        assert problems(without, schema) == [unnamed(name)]
        # The name gone from the whole page.
        assert problems(page.replace(f"`{name}`", ""), schema) == [unnamed(name)]


def test_a_property_added_to_the_schema_is_reported(page, schema):
    schema["properties"]["added"] = {"type": "string"}
    elsewhere = page + "\n### `other.json`\n\n- Fields: `added`\n"
    assert problems(elsewhere, schema) == [unnamed("added")]


def test_a_schema_without_top_level_properties_is_reported(page):
    missing = [f"{SCHEMA_NAME}: no top-level property was found"]
    assert problems(page, {}) == missing
    assert problems(page, {"properties": {}}) == missing


def test_a_missing_entry_is_reported(page, schema):
    assert problems(page.replace(ENTRY, "### The matrix", 1), schema) == [
        f'{PAGE} has no entry "{ENTRY}"']
