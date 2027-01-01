"""The "Technique fields" section of docs/schema.md names every technique field the schema declares.

The test reads the properties schema/threat-matrix-v1.2.schema.json declares for an entry of
``techniques`` when it runs, so it holds no list of names: a property added to the schema fails
it until the section names the property in a code span. Only that section is read, since
elsewhere on the page `name`, `version` and `description` are fields of other objects and files,
and a mention there does not name the technique's field. A schema in which no technique property
is found is a failure too.

tests/test_field_table_complete.py holds the same for the field table of README.md.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
SCHEMA_NAME = "schema/threat-matrix-v1.2.schema.json"

SECTION_RE = re.compile(r"^## Technique fields[ \t]*\n(.*?)(?=^#{1,2} |\Z)",
                        re.MULTILINE | re.DOTALL)
CODE_RE = re.compile(r"`([^`\n]+)`")


def technique_fields(schema):
    """The names of the properties the schema declares for an entry of ``techniques``."""
    node = schema.get("properties", {}).get("techniques", {}).get("items", {})
    while "$ref" in node:
        target = schema
        for key in node["$ref"].removeprefix("#/").split("/"):
            target = target[key]
        node = target
    return list(node.get("properties", {}))


def problems(page, schema):
    """One line for each declared technique field the section does not name in a code span."""
    declared = technique_fields(schema)
    if not declared:
        return [f"{SCHEMA_NAME}: no technique property was found"]
    section = SECTION_RE.search(page)
    if not section:
        return [f'{PAGE} has no section "## Technique fields"']
    named = set(CODE_RE.findall(section.group(1)))
    return [f"{PAGE}: Technique fields does not name {name}, which {SCHEMA_NAME} declares"
            for name in declared if name not in named]


@pytest.fixture(scope="module")
def page():
    return (ROOT / PAGE).read_text(encoding="utf-8")


@pytest.fixture
def schema():
    return json.loads((ROOT / SCHEMA_NAME).read_text(encoding="utf-8"))


def test_the_page_names_every_technique_field(page, schema):
    assert problems(page, schema) == []


def test_each_field_the_section_leaves_out_is_reported(page, schema):
    for name in technique_fields(schema):
        missing = [f"{PAGE}: Technique fields does not name {name}, which {SCHEMA_NAME} declares"]
        # The name without its code span in the section; any mention elsewhere stays.
        without = SECTION_RE.sub(lambda m: m.group(0).replace(f"`{name}`", name), page)
        assert problems(without, schema) == missing
        # The name gone from the whole page.
        assert problems(page.replace(f"`{name}`", ""), schema) == missing


def test_a_property_added_to_the_schema_is_reported(page, schema):
    schema["$defs"]["technique"]["properties"]["added"] = {"type": "string"}
    elsewhere = page + "\n## Another section\n\n- `added`: text.\n"
    assert problems(elsewhere, schema) == [
        f"{PAGE}: Technique fields does not name added, which {SCHEMA_NAME} declares"]


def test_a_schema_without_technique_properties_is_reported(page, schema):
    missing = [f"{SCHEMA_NAME}: no technique property was found"]
    assert problems(page, {}) == missing
    schema["$defs"]["technique"]["properties"] = {}
    assert problems(page, schema) == missing


def test_a_missing_section_is_reported(page, schema):
    assert problems(page.replace("## Technique fields", "## Fields", 1), schema) == [
        f'{PAGE} has no section "## Technique fields"']
