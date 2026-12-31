"""technique-ids.json lists every technique id of matrix.json, and CONTRIBUTING.md says so.

GOVERNANCE.md describes technique-ids.json as the technique id list, kept in step with
matrix.json, so an id enters it with the technique's record and not at a release. The ids each
release published are in published-technique-ids.json, which tests/test_published_technique_ids.py
covers: a published id cannot leave the matrix. This file holds the other direction, that a
technique in matrix.json cannot be left out of the list, and that the section of CONTRIBUTING.md
on proposing a technique names the file, so a contributor learns of it before the test fails.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST = "technique-ids.json"
HEADING = "## Proposing a New Technique"
# The name on its own: published-technique-ids.json ends in the same words and is another file.
NAME_RE = re.compile(r"(?<![\w-])" + re.escape(LIST))
FENCED_RE = re.compile(r"^```.*?^```[ \t]*$", re.M | re.S)


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def absent_ids(matrix, listed):
    """The technique ids of `matrix` that `listed`, the content of technique-ids.json, lacks."""
    return sorted({t["id"] for t in matrix["techniques"]} - set(listed["ids"]))


def section(text, heading):
    """The text under a level-two heading, up to the next one; empty without the heading. Fenced
    blocks are left out, as the technique template in one of them has headings of its own."""
    _, _, rest = ("\n" + FENCED_RE.sub("", text)).partition(f"\n{heading}\n")
    return rest.partition("\n## ")[0]


def test_every_technique_of_the_matrix_is_listed():
    matrix = load("matrix.json")
    assert matrix["techniques"], "matrix.json holds no technique"
    absent = absent_ids(matrix, load(LIST))
    assert not absent, f"in matrix.json but absent from {LIST}: {', '.join(absent)}"


def test_an_id_left_out_of_the_list_is_reported():
    matrix = {"techniques": [{"id": "T-1003"}, {"id": "T-1001"}, {"id": "T-1002"}]}
    assert absent_ids(matrix, {"ids": ["T-1002"]}) == ["T-1001", "T-1003"]
    assert absent_ids(matrix, {"ids": ["T-1001", "T-1002", "T-1003"]}) == []


def test_contributing_names_the_list_where_it_explains_adding_a_technique():
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    steps = section(text, HEADING)
    assert steps, f"CONTRIBUTING.md has no section {HEADING!r}"
    assert NAME_RE.search(steps), f"CONTRIBUTING.md does not name {LIST} under {HEADING!r}"


def test_the_published_list_is_not_taken_for_the_id_list():
    assert not NAME_RE.search("`published-technique-ids.json`")
    assert NAME_RE.search("`technique-ids.json`")
