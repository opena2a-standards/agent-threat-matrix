"""docs/schema.md names every field of a tactic, a family, an attack path and wildPrevalenceSource.

The test reads the properties schema/threat-matrix-v1.2.schema.json declares for an entry of
``tactics``, of ``attackClasses`` and of ``attackPaths`` and for ``wildPrevalenceSource`` when it
runs, following each ``$ref``, so it holds no list of names: a property added to the schema fails
it until the section for that kind names the property in a code span. An object inside one of
them, such as the ``period`` of ``wildPrevalenceSource``, is read too. Only the section for the
kind is read, since `id`, `name` and `description` are fields of all three entries, and a mention
in one section does not name the field of another.

The schema declares properties for all four kinds, so none is left out here. A kind for which no
property is found is a failure, since the test would then hold its section to nothing.

tests/test_schema_doc_technique_fields.py and tests/test_schema_doc_top_level_fields.py hold the
same for the fields of a technique and the top-level fields.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
SCHEMA_NAME = "schema/threat-matrix-v1.2.schema.json"

# The top-level property of the schema that holds each kind, and the heading of its section.
SECTIONS = {
    "tactics": "## Tactic fields",
    "attackClasses": "## Family fields",
    "attackPaths": "## Attack path fields",
    "wildPrevalenceSource": "## Wild prevalence source fields",
}
KINDS = list(SECTIONS)

CODE_RE = re.compile(r"`([^`\n]+)`")


def section_re(kind):
    return re.compile(rf"^{re.escape(SECTIONS[kind])}[ \t]*\n(.*?)(?=^#{{1,2}} |\Z)",
                      re.MULTILINE | re.DOTALL)


def declared_fields(schema, kind):
    """The property names declared for the kind and for the objects in it, in the order met."""
    names = []
    followed = set()

    def walk(node):
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if ref is not None and ref not in followed:
            followed.add(ref)
            target = schema
            for key in ref.removeprefix("#/").split("/"):
                target = target[key]
            walk(target)
        properties = node.get("properties", {})
        names.extend(name for name in properties if name not in names)
        for member in properties.values():
            walk(member)
        walk(node.get("items"))
        for keyword in ("allOf", "anyOf", "oneOf"):
            for member in node.get(keyword, []):
                walk(member)

    walk(schema.get("properties", {}).get(kind))
    return names


def unnamed(kind, name):
    return (f'{PAGE}: section "{SECTIONS[kind]}" does not name {name}, '
            f"which {SCHEMA_NAME} declares for {kind}")


def problems(page, schema, kind):
    """One line for each field declared for the kind that its section does not name."""
    declared = declared_fields(schema, kind)
    if not declared:
        return [f"{SCHEMA_NAME}: no property was found for {kind}"]
    section = section_re(kind).search(page)
    if not section:
        return [f'{PAGE} has no section "{SECTIONS[kind]}"']
    named = set(CODE_RE.findall(section.group(1)))
    return [unnamed(kind, name) for name in declared if name not in named]


@pytest.fixture(scope="module")
def page():
    return (ROOT / PAGE).read_text(encoding="utf-8")


@pytest.fixture
def schema():
    return json.loads((ROOT / SCHEMA_NAME).read_text(encoding="utf-8"))


@pytest.mark.parametrize("kind", KINDS)
def test_the_section_names_every_field(page, schema, kind):
    assert problems(page, schema, kind) == []


@pytest.mark.parametrize("kind", KINDS)
def test_every_key_matrix_json_holds_is_read_from_the_schema(schema, kind):
    """The schema admits no undeclared key, so a key missing here is one the walk did not reach."""
    value = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))[kind]
    entries = value if isinstance(value, list) else [value]
    assert entries
    assert {key for entry in entries for key in entry} <= set(declared_fields(schema, kind))


@pytest.mark.parametrize("kind", KINDS)
def test_each_field_the_section_leaves_out_is_reported(page, schema, kind):
    for name in declared_fields(schema, kind):
        # The name without its code span in the section; any mention elsewhere stays.
        without = section_re(kind).sub(lambda m: m.group(0).replace(f"`{name}`", name), page)
        assert problems(without, schema, kind) == [unnamed(kind, name)]


@pytest.mark.parametrize("kind", KINDS)
def test_a_property_added_to_the_schema_is_reported(page, schema, kind):
    elsewhere = page + "\n## Another section\n\n- `added`: text.\n"
    node = schema["properties"][kind]
    node = node.get("items", node)
    # Beside the reference, in an object of its own: the walk reads it and the object in it.
    node["properties"] = {"added": {"type": "object", "properties": {"inner": {}}}}
    assert problems(elsewhere, schema, kind) == [unnamed(kind, "added"), unnamed(kind, "inner")]
    # In the definition the reference names.
    del node["properties"]
    definition = schema["$defs"][node["$ref"].rsplit("/", 1)[1]]
    definition["properties"]["added"] = {"type": "string"}
    assert problems(elsewhere, schema, kind) == [unnamed(kind, "added")]
    # The other kinds do not have the field.
    assert [other for other in KINDS if problems(page, schema, other)] == [kind]


def test_the_fields_of_the_period_are_read(page, schema):
    period = schema["$defs"]["wildPrevalenceSource"]["properties"]["period"]["properties"]
    assert set(period) <= set(declared_fields(schema, "wildPrevalenceSource"))
    period["added"] = {"type": "string"}
    assert problems(page, schema, "wildPrevalenceSource") == [
        unnamed("wildPrevalenceSource", "added")]


@pytest.mark.parametrize("kind", KINDS)
def test_a_kind_without_properties_is_reported(page, schema, kind):
    missing = [f"{SCHEMA_NAME}: no property was found for {kind}"]
    assert problems(page, {}, kind) == missing
    schema["properties"][kind] = {"type": "array", "items": {"type": "object"}}
    assert problems(page, schema, kind) == missing


@pytest.mark.parametrize("kind", KINDS)
def test_a_missing_section_is_reported(page, schema, kind):
    missing = [f'{PAGE} has no section "{SECTIONS[kind]}"']
    assert problems(page.replace(SECTIONS[kind], "## Fields", 1), schema, kind) == missing
    # A heading of another level is not the section.
    assert problems(page.replace(SECTIONS[kind], "#" + SECTIONS[kind], 1), schema, kind) == missing
