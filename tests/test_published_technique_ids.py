"""S23 of scripts/validate_matrix.py: an id a release published stays in the matrix.

published-technique-ids.json holds one block per released version. Each case runs the
validator on a scratch copy of the files it reads, so the committed files are never written.
The copy has no git history, so S11 checks only the shape of matrixCommit there, and an id
taken out of matrix.json and technique-ids.json together is left for S23 alone to report.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PUBLISHED = "published-technique-ids.json"
FILES = ("matrix.json", "technique-ids.json", PUBLISHED,
         "schema/threat-matrix-v1.2.schema.json", "schema/consumer-readiness.json",
         "schema/evidence-sources.schema.json", "scripts/validate_matrix.py",
         "scripts/generate_stix.py", "stix/agent-threat-matrix-bundle.json",
         "evidence-gaps.json", "no-wild-observation.json", "evidence-sources.json")
GONE = "T-9005"


@pytest.fixture
def tree(tmp_path) -> Path:
    for rel in FILES:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, target)
    return tmp_path


def load(root: Path, rel: str):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def dump(root: Path, rel: str, data) -> None:
    (root / rel).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def script(root: Path, name: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(root / "scripts" / name)],
                          capture_output=True, text=True, timeout=120)


def findings(root: Path) -> list:
    """The findings of a run that must exit 1."""
    proc = script(root, "validate_matrix.py")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    return [line[4:] for line in proc.stderr.splitlines() if line.startswith("  - ")]


def remove_technique(root: Path, tid: str) -> None:
    """Take tid out of matrix.json, with every list there that names it, and out of
    technique-ids.json, and render the STIX bundle, evidence-gaps.json and
    no-wild-observation.json again."""
    matrix = load(root, "matrix.json")
    kept = [t for t in matrix["techniques"] if t["id"] != tid]
    assert len(kept) == len(matrix["techniques"]) - 1
    matrix["techniques"] = kept
    for group in matrix["attackClasses"] + matrix["attackPaths"]:
        if tid in group.get("techniques", []):
            group["techniques"].remove(tid)
    dump(root, "matrix.json", matrix)
    listed = load(root, "technique-ids.json")
    listed["ids"].remove(tid)
    dump(root, "technique-ids.json", listed)
    proc = script(root, "generate_stix.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def add_block(root: Path, version: str, ids: list) -> None:
    published = load(root, PUBLISHED)
    published["releases"].append({"version": version, "ids": ids})
    dump(root, PUBLISHED, published)


def published_ids(root: Path) -> list:
    return list(load(root, PUBLISHED)["releases"][-1]["ids"])


def test_committed_tree_is_green():
    proc = script(ROOT, "validate_matrix.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_the_first_block_is_version_1_2_with_its_61_ids():
    first = load(ROOT, PUBLISHED)["releases"][0]
    assert first["version"] == "1.2"
    assert len(first["ids"]) == len(set(first["ids"])) == 61


def test_a_published_technique_taken_out_of_the_matrix_and_the_id_list_is_red(tree):
    remove_technique(tree, GONE)
    found = findings(tree)
    assert len(found) == 2 and all(line.startswith(f"S23 {GONE}: ") for line in found), found
    assert "published in version 1.2 but absent from matrix.json" in found[0]
    assert "absent from technique-ids.json" in found[1]


def test_only_s23_holds_that_removal(tree):
    """With the id out of the blocks too, the same removal passes every other rule."""
    remove_technique(tree, GONE)
    published = load(tree, PUBLISHED)
    published["releases"][0]["ids"].remove(GONE)
    dump(tree, PUBLISHED, published)
    proc = script(tree, "validate_matrix.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_a_deprecated_technique_counts_as_present(tree):
    matrix = load(tree, "matrix.json")
    technique = next(t for t in matrix["techniques"] if t["id"] == GONE)
    technique.update(status="deprecated", replacedBy="T-9004")
    dump(tree, "matrix.json", matrix)
    assert script(tree, "generate_stix.py").returncode == 0
    proc = script(tree, "validate_matrix.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_a_later_block_with_every_earlier_id_is_green(tree):
    add_block(tree, "1.3", published_ids(tree))
    proc = script(tree, "validate_matrix.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_a_later_block_that_lacks_an_earlier_id_is_red(tree):
    add_block(tree, "1.3", [tid for tid in published_ids(tree) if tid != GONE])
    assert findings(tree) == [f"S23 {GONE}: {PUBLISHED} lists it in version 1.2 but not in version "
                              f"1.3, the next block"]


def test_an_id_of_an_earlier_block_alone_must_still_be_in_the_matrix(tree):
    remove_technique(tree, GONE)
    add_block(tree, "1.3", [tid for tid in published_ids(tree) if tid != GONE])
    found = findings(tree)
    assert any(line.startswith(f"S23 {GONE}: published in version 1.2 but absent from matrix.json")
               for line in found), found


def test_an_id_of_the_last_block_missing_from_the_id_list_is_red(tree):
    listed = load(tree, "technique-ids.json")
    listed["ids"].remove(GONE)
    dump(tree, "technique-ids.json", listed)
    assert (f"S23 {GONE}: published in version 1.2, the last block of {PUBLISHED}, but absent from "
            f"technique-ids.json") in findings(tree)


def test_a_missing_file_is_red(tree):
    (tree / PUBLISHED).unlink()
    assert findings(tree) == [f"S23 {PUBLISHED} is missing or does not parse: no such file"]


@pytest.mark.parametrize("data, reason", [
    ([], "releases is not a list of one or more blocks"),
    (None, "releases is not a list of one or more blocks"),
    ({"releases": []}, "releases is not a list of one or more blocks"),
    ({"releases": [{"ids": ["T-1001"]}]}, "releases[0] has no version"),
    ({"releases": [{"version": "1.2", "ids": []}]},
     "releases[0] (version 1.2) ids is not a list of one or more technique ids"),
    ({"releases": [{"version": "1.2", "ids": [["T-1001"]]}]},
     "releases[0] (version 1.2) ids is not a list of one or more technique ids"),
    ({"releases": [{"version": "1.2", "ids": ["T-1001"]}, {"version": "1.2", "ids": ["T-1001"]}]},
     "releases[1] repeats version 1.2"),
], ids=["array", "null", "no block", "no version", "no ids", "id not a string", "version twice"])
def test_a_file_without_the_blocks_is_red_not_a_traceback(tree, data, reason):
    dump(tree, PUBLISHED, data)
    assert findings(tree) == [f"S23 {PUBLISHED}: {reason}"]
