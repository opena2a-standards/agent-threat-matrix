"""README.md's technique field table names the fields the schema declares, and no other.

"Matrix Overview" says "Each technique carries these fields" and gives a table whose first
column names the fields in code spans. A reader of matrix.json takes that table for the whole
list. The test reads the properties schema/threat-matrix-v1.2.schema.json declares for an entry
of ``techniques`` when it runs, so it holds no list of names: a property added to the schema
fails it until the table names the property, and so does a name in the table that the schema
does not declare. A field that stands only in the second column, or in the first column without
a code span, is not named.

tests/test_readme_wild_prevalence_row.py holds what the row for the wild prevalence pair says.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
SCHEMA_NAME = "schema/threat-matrix-v1.2.schema.json"

SECTION_RE = re.compile(r"^## Matrix Overview[ \t]*\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)
TABLE_RE = re.compile(r"^\| Field \| Holds \|[ \t]*\n\|[-| :]+\|[ \t]*\n((?:\|.*(?:\n|\Z))*)",
                      re.MULTILINE)
FIRST_CELL_RE = re.compile(r"^\|([^|]*)\|", re.MULTILINE)
CODE_RE = re.compile(r"`([^`]+)`")


def schema_fields(schema):
    """The names of the properties the schema declares for an entry of ``techniques``."""
    node = schema["properties"]["techniques"]["items"]
    while "$ref" in node:
        target = schema
        for key in node["$ref"].removeprefix("#/").split("/"):
            target = target[key]
        node = target
    return list(node["properties"])


def table_fields(readme):
    """The names in code spans in the field table's first column, or None without the table."""
    section = SECTION_RE.search(readme)
    table = section and TABLE_RE.search(section.group(1))
    if not table:
        return None
    return [name for cell in FIRST_CELL_RE.findall(table.group(1))
            for name in CODE_RE.findall(cell)]


def problems(readme, declared):
    """One line for each declared field the table leaves out, and each it names undeclared."""
    named = table_fields(readme)
    if named is None:
        return ["README.md: no field table under Matrix Overview"]
    return ([f"README.md: the field table does not name {name}, which {SCHEMA_NAME} declares"
             for name in declared if name not in named]
            + [f"README.md: the field table names {name}, which {SCHEMA_NAME} does not declare"
               for name in named if name not in declared])


@pytest.fixture(scope="module")
def readme():
    return README.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def declared():
    return schema_fields(json.loads((ROOT / SCHEMA_NAME).read_text(encoding="utf-8")))


def test_the_table_and_the_schema_name_the_same_fields(readme, declared):
    assert declared, "the schema declares no technique property"
    assert problems(readme, declared) == []


def test_each_declared_field_the_table_leaves_out_is_reported(readme, declared):
    for name in declared:
        # The name without its code span in the first column; any other mention stays.
        without = re.sub(rf"^(\|[^|\n]*)`{name}`", rf"\1{name}", readme, flags=re.MULTILINE)
        assert problems(without, declared) == [
            f"README.md: the field table does not name {name}, which {SCHEMA_NAME} declares"]


def test_a_property_added_to_the_schema_is_reported(readme, declared):
    # Named in the second column, and in the first column of a table of another section.
    elsewhere = (readme.replace("| `tactic` | ", "| `tactic` | `added` ", 1)
                 + "\n## Another section\n\n| Field | Holds |\n|---|---|\n| `added` | Text |\n")
    assert problems(elsewhere, [*declared, "added"]) == [
        f"README.md: the field table does not name added, which {SCHEMA_NAME} declares"]


def test_a_field_the_schema_does_not_declare_is_reported(readme, declared):
    extra = readme.replace("| `tactic` | ", "| `tactic`, `gone` | ", 1)
    assert problems(extra, declared) == [
        f"README.md: the field table names gone, which {SCHEMA_NAME} does not declare"]


def test_a_missing_table_is_reported(readme, declared):
    missing = ["README.md: no field table under Matrix Overview"]
    assert problems(readme.replace("| Field | Holds |", "| Name | Text |", 1), declared) == missing
    assert problems(readme.replace("## Matrix Overview", "## Overview", 1), declared) == missing
