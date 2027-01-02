"""The "Evidence source fields" section of docs/schema.md names every field of evidence-sources.json.

The test reads the property names schema/evidence-sources.schema.json declares when it runs, at
the top level, in its nested objects and in the items of its arrays, so it holds no list of
names: a property added to the schema anywhere fails it until the section names the property in
a code span. Only that section is read, since elsewhere on the page `name`, `id`, `description`
and `commit` are fields of a technique or of another file, and a mention there does not name the
field of evidence-sources.json. A schema in which no property is found is a failure too.

A name that two objects declare, such as `path`, is one name: the test holds the section to the
name, not to the list it stands in.

tests/test_schema_doc_technique_fields.py and tests/test_schema_doc_top_level_fields.py hold the
same for the fields of matrix.json.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/schema.md"
SCHEMA_NAME = "schema/evidence-sources.schema.json"
SECTION = "## Evidence source fields"

SECTION_RE = re.compile(rf"^{re.escape(SECTION)}[ \t]*\n(.*?)(?=^#{{1,2}} |\Z)",
                        re.MULTILINE | re.DOTALL)
CODE_RE = re.compile(r"`([^`\n]+)`")

# The JSON Schema keywords whose value is a schema, a list of schemas or an object of schemas by
# name. No other keyword is followed, so a `const`, an `enum` or a `default` that holds an object
# with a key "properties" declares nothing.
SCHEMA_KEYWORDS = ("items", "additionalProperties", "unevaluatedItems", "unevaluatedProperties",
                   "contains", "propertyNames", "not", "if", "then", "else")
SCHEMA_LIST_KEYWORDS = ("allOf", "anyOf", "oneOf", "prefixItems")
SCHEMA_MAP_KEYWORDS = ("properties", "patternProperties", "dependentSchemas", "$defs",
                       "definitions")


def declared_fields(schema):
    """The property names the schema declares anywhere in it, each once, in the order met."""
    names = []

    def walk(node):
        if not isinstance(node, dict):
            return
        properties = node.get("properties")
        if isinstance(properties, dict):
            names.extend(name for name in properties if name not in names)
        for keyword in SCHEMA_KEYWORDS:
            walk(node.get(keyword))
        for keyword in SCHEMA_LIST_KEYWORDS:
            for member in node.get(keyword) if isinstance(node.get(keyword), list) else ():
                walk(member)
        for keyword in SCHEMA_MAP_KEYWORDS:
            for member in node[keyword].values() if isinstance(node.get(keyword), dict) else ():
                walk(member)

    walk(schema)
    return names


def unnamed(name):
    return f"{PAGE}: Evidence source fields does not name {name}, which {SCHEMA_NAME} declares"


def problems(page, schema):
    """One line for each declared field the section does not name in a code span."""
    declared = declared_fields(schema)
    if not declared:
        return [f"{SCHEMA_NAME}: no property was found"]
    section = SECTION_RE.search(page)
    if not section:
        return [f'{PAGE} has no section "{SECTION}"']
    named = set(CODE_RE.findall(section.group(1)))
    return [unnamed(name) for name in declared if name not in named]


@pytest.fixture(scope="module")
def page():
    return (ROOT / PAGE).read_text(encoding="utf-8")


@pytest.fixture
def schema():
    return json.loads((ROOT / SCHEMA_NAME).read_text(encoding="utf-8"))


def test_the_page_names_every_field(page, schema):
    assert problems(page, schema) == []


def test_the_fields_of_nested_objects_and_array_items_are_read(schema):
    """The walk reaches past the top level, so the test above is about more than two names."""
    declared = declared_fields(schema)
    assert len(declared) == len(set(declared))
    assert set(schema["properties"]) < set(declared)
    for definition in schema["$defs"].values():
        assert set(definition.get("properties", {})) <= set(declared)
    # The data file holds no key the walk did not find: the schema admits no other property.
    data = json.loads((ROOT / "evidence-sources.json").read_text(encoding="utf-8"))

    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield key
                yield from keys(value)
        elif isinstance(node, list):
            for member in node:
                yield from keys(member)

    assert set(keys(data)) <= set(declared)


def test_each_field_the_section_leaves_out_is_reported(page, schema):
    for name in declared_fields(schema):
        # The name without its code span in the section; any mention elsewhere stays.
        without = SECTION_RE.sub(lambda m: m.group(0).replace(f"`{name}`", name), page)
        assert problems(without, schema) == [unnamed(name)]
        # The name gone from the whole page.
        assert problems(page.replace(f"`{name}`", ""), schema) == [unnamed(name)]


def test_a_property_added_anywhere_in_the_schema_is_reported(page, schema):
    elsewhere = page + "\n## Another section\n\n- `added`: text.\n"
    original = json.dumps(schema)
    for path in ([], ["$defs", "dvaa"], ["$defs", "challengeFile"], ["$defs", "challenge"],
                 ["$defs", "scenarioPage"], ["$defs", "page"], ["$defs", "name"]):
        changed = json.loads(original)
        node = changed
        for key in path:
            node = node[key]
        node["properties"]["added"] = {"type": "string"}
        assert problems(elsewhere, changed) == [unnamed("added")], path
    # Declared in the items of an array, and in an object inside an object, with no $ref.
    changed = json.loads(original)
    changed["properties"]["list"] = {"type": "array", "items": {
        "type": "object", "properties": {"inner": {
            "type": "object", "properties": {"innermost": {"type": "string"}}}}}}
    assert problems(page, changed) == [unnamed("list"), unnamed("inner"), unnamed("innermost")]
    # Declared under a keyword that combines schemas.
    changed = json.loads(original)
    changed["$defs"]["page"]["allOf"] = [{"properties": {"combined": {"type": "string"}}}]
    assert problems(page, changed) == [unnamed("combined")]


def test_only_a_schema_declares_a_field(page, schema):
    # A value is not a schema: a key "properties" inside a const declares nothing.
    schema["$defs"]["dvaa"]["properties"]["repository"]["const"] = {"properties": {"value": 1}}
    schema["$defs"]["dvaa"]["properties"]["read"]["examples"] = [{"properties": {"example": 1}}]
    assert problems(page, schema) == []
    # A property named as a keyword is a field, and the keywords of its schema are not.
    schema["properties"]["properties"] = {"type": "string", "description": "text"}
    schema["properties"]["items"] = {"type": "string"}
    assert problems(page, schema) == [unnamed("properties"), unnamed("items")]


def test_a_schema_without_properties_is_reported(page, schema):
    missing = [f"{SCHEMA_NAME}: no property was found"]
    assert problems(page, {}) == missing
    assert problems(page, {"properties": {}, "$defs": {"dvaa": {"type": "object"}}}) == missing


def test_a_missing_section_is_reported(page, schema):
    assert problems(page.replace(SECTION, "## Fields", 1), schema) == [
        f'{PAGE} has no section "{SECTION}"']
    # A heading of another level is not the section.
    assert problems(page.replace(SECTION, "#" + SECTION, 1), schema) == [
        f'{PAGE} has no section "{SECTION}"']
