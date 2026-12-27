"""A README sentence about the live API is checked against the live payload.

README.md stated, in prose, which version the live API at api.oa2a.org labels the
matrix with, which version this repository is at, and that the technique and tactic
counts agree. A second paragraph stated that the API serves each technique's family as its
attackClass. scripts/check_live_api_drift.py fetches that payload, so it is the check
that must hold both to it, and that must compare each technique's fields by id. The live
API now serves version 1.2 and the family field, so README.md holds neither paragraph;
the cases that need them read OLD_README, the README with both put back. Every case stubs
the fetch: no network is used.
"""

import copy
import importlib.util
import io
import json
import shutil
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_live_api_drift.py"
SPEC = json.loads((ROOT / "matrix.json").read_text())
README = (ROOT / "README.md").read_text()
# The two paragraphs README.md held while the live API served 1.1 with the family in attackClass.
VERSION_PARAGRAPH = (
    "The live API at `https://api.oa2a.org/api/v1/threat-matrix` still labels the matrix 1.1 "
    "while this repository is at 1.2; the technique and tactic counts agree.")
CLASS_PARAGRAPH = (
    "In that API's response, each technique's `attackClass` holds its family, such as "
    "`RAG-POISON`, and there is no `family` field; the canonical class is not served. Tell the "
    "two shapes apart by the `family` field, not by the version: where a technique has no "
    "`family`, read `attackClass` as its family and take its canonical class from `matrix.json` "
    "by technique id.")
OLD_README = README.rstrip("\n") + f"\n\n{VERSION_PARAGRAPH}\n\n{CLASS_PARAGRAPH}\n"
CLAIM_LINE = next(n for n, line in enumerate(OLD_README.splitlines(), 1)
                  if "labels the matrix" in line)
CLASS_LINE = next((n for n, line in enumerate(OLD_README.splitlines(), 1)
                   if "each technique's `attackClass` holds its family" in line), None)


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_live_api_drift", CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CHK = _load_checker()


def _serve_family_as_attack_class(live):
    for technique in live["techniques"]:
        technique["attackClass"] = technique.pop("family")
    return live


def _without_live_statements(text):
    """The README without the two paragraphs about the live API."""
    return "\n".join(line for line in text.splitlines()
                     if "labels the matrix" not in line and "`attackClass` holds its family" not in line)


def _live(version, drop_technique=False):
    """A live payload identical to matrix.json apart from the version it serves and, below
    the version of matrix.json, the family served as attackClass with no family field."""
    live = copy.deepcopy(SPEC)
    live["version"] = version
    if version != SPEC["version"]:
        _serve_family_as_attack_class(live)
    if drop_technique:
        live["techniques"] = live["techniques"][:-1]
    return live


def _readme(live_version="1.1", repo_version="1.2"):
    old = "still labels the matrix 1.1 while this repository is at 1.2"
    assert OLD_README.count(old) == 1
    return OLD_README.replace(
        old,
        f"still labels the matrix {live_version} while this repository is at {repo_version}",
    )


def test_shipped_readme_states_no_live_version_and_no_served_family():
    assert CHK.LIVE_CLAIM not in README
    assert CHK.CLASS_CLAIM not in README
    assert "no `family` field" not in README


def test_shipped_readme_matches_a_live_api_serving_matrix_json():
    assert CHK.readme_findings(README, _live(SPEC["version"]), SPEC) == []


def test_old_readme_matches_a_live_api_serving_1_1():
    assert CHK.readme_findings(OLD_README, _live("1.1"), SPEC) == []


def test_wrong_live_version_in_readme_is_reported():
    findings = CHK.readme_findings(_readme(live_version="1.0"), _live("1.1"), SPEC)
    assert findings == [
        f"README.md:{CLAIM_LINE} says the live API labels the matrix 1.0; it serves '1.1'"
    ]


def test_wrong_repository_version_in_readme_is_reported():
    findings = CHK.readme_findings(_readme(repo_version="1.3"), _live("1.1"), SPEC)
    assert findings == [
        f"README.md:{CLAIM_LINE} says this repository is at 1.3; matrix.json says '1.2'"
    ]


def test_sentence_must_go_once_the_live_api_catches_up():
    findings = CHK.readme_findings(OLD_README, _live("1.2"), SPEC)
    assert len(findings) == 2
    assert findings[0].startswith(
        f"README.md:{CLAIM_LINE} says the live API labels the matrix 1.1; it serves '1.2'")
    assert "remove the sentence" in findings[0]
    assert findings[1].startswith(f"README.md:{CLASS_LINE} says the live API serves the family")


def test_a_gap_stated_between_equal_versions_is_reported():
    live = _serve_family_as_attack_class(_live("1.2"))
    findings = CHK.readme_findings(_readme(live_version="1.2"), live, SPEC)
    assert len(findings) == 1
    assert "remove the sentence" in findings[0]


def test_counts_agree_claim_is_checked():
    findings = CHK.readme_findings(OLD_README, _live("1.1", drop_technique=True), SPEC)
    n = len(SPEC["techniques"])
    assert findings == [
        f"README.md:{CLAIM_LINE} says the technique and tactic counts agree; "
        f"techniques: live API has {n - 1}, matrix.json has {n}"
    ]


def test_unparseable_live_version_claim_is_reported():
    text = OLD_README.replace("still labels the matrix 1.1", "still labels the matrix one-point-one")
    findings = CHK.readme_findings(text, _live("1.1"), SPEC)
    assert findings == [
        f"README.md:{CLAIM_LINE} states the live API's matrix version, but no version "
        f"number follows 'labels the matrix'"
    ]


# ------------------------------------------------------------------ main() wiring

def _run_main(monkeypatch, readme_text, live, event=None):
    td = Path(tempfile.mkdtemp(prefix="atm-live-readme-"))
    try:
        shutil.copy(ROOT / "matrix.json", td / "matrix.json")
        (td / "README.md").write_text(readme_text)
        body = json.dumps(live).encode()
        monkeypatch.setattr(CHK.urllib.request, "urlopen",
                            lambda url, timeout=None: io.BytesIO(body))
        if event:
            monkeypatch.setenv("GITHUB_EVENT_NAME", event)
        else:
            monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
        monkeypatch.chdir(td)
        return CHK.main()
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_main_fails_on_a_wrong_readme_version_that_is_otherwise_a_noted_drift(monkeypatch, capsys):
    # On a pull request the newer matrix version is a note, not a failure, so the
    # README sentence is the only thing wrong here.
    rc = _run_main(monkeypatch, _readme(live_version="1.0"), _live("1.1"), event="pull_request")
    out = capsys.readouterr().out
    assert rc == 1, out
    assert f"README.md:{CLAIM_LINE} says the live API labels the matrix 1.0" in out


def test_main_fails_when_the_registry_caught_up_but_the_readme_did_not(monkeypatch, capsys):
    rc = _run_main(monkeypatch, OLD_README, _live(SPEC["version"]))
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "remove the sentence" in out


def test_main_passes_the_old_readme_on_a_pull_request(monkeypatch, capsys):
    rc = _run_main(monkeypatch, OLD_README, _live("1.1"), event="pull_request")
    out = capsys.readouterr().out
    assert rc == 0, out


def test_main_passes_once_the_sentence_is_removed_after_the_registry_catches_up(monkeypatch, capsys):
    assert _without_live_statements(OLD_README).rstrip("\n") == README.rstrip("\n")
    rc = _run_main(monkeypatch, _without_live_statements(OLD_README), _live(SPEC["version"]))
    out = capsys.readouterr().out
    assert rc == 0, out


def test_main_passes_the_shipped_readme_on_a_live_api_serving_matrix_json(monkeypatch, capsys):
    rc = _run_main(monkeypatch, README, _live(SPEC["version"]))
    out = capsys.readouterr().out
    assert rc == 0, out
    assert out.startswith(f"Live registry matches matrix.json: version {SPEC['version']}, ")


# ------------------------------------------------------------------ each technique, by id

def test_a_served_family_under_attack_class_is_a_finding_on_every_technique():
    n = len(SPEC["techniques"])
    findings = CHK.record_findings(_live("1.1"), SPEC)
    assert [f.split(" techniques", 1)[0] for f in findings] == [
        f"family differs on {n} of {n}", f"attackClass differs on {n} of {n}"]
    first = SPEC["techniques"][0]
    assert f"{first['id']}: live API serves {first['family']!r}, " \
           f"matrix.json says {first['attackClass']!r}" in findings[1]


def test_a_payload_with_the_fields_of_matrix_json_has_no_finding():
    assert CHK.record_findings(_live(SPEC["version"]), SPEC) == []
    assert CHK.id_findings(_live(SPEC["version"]), SPEC) == []


@pytest.mark.parametrize("field, value", [
    ("family", "MADE-UP"), ("attackClass", "benign"), ("evidenceTier", "made-up"),
    ("dvaaValidation", "made-up"), ("hmaChecks", ["MADE-UP-001"]), ("oasbControls", ["99.9"]),
])
def test_one_changed_field_is_found_on_its_technique_alone(field, value):
    live = _live(SPEC["version"])
    technique = live["techniques"][5]
    technique[field] = value
    findings = CHK.record_findings(live, SPEC)
    assert len(findings) == 1
    assert findings[0].startswith(f"{field} differs on 1 of ")
    assert findings[0].endswith(f"({technique['id']})")


def test_techniques_are_compared_by_id_and_not_by_position():
    live = _live(SPEC["version"])
    live["techniques"].reverse()
    assert CHK.record_findings(live, SPEC) == []


def test_an_id_swapped_under_equal_counts_is_found():
    live = _live(SPEC["version"])
    old, live["techniques"][0]["id"] = live["techniques"][0]["id"], "T-0000"
    assert CHK.id_findings(live, SPEC) == [
        "technique ids only in the live API: T-0000", f"technique ids only in matrix.json: {old}"]


def test_main_fails_on_the_old_fields_under_the_current_version(monkeypatch, capsys):
    # The 1.2 release held the family in attackClass, so an import of it carries the
    # version of matrix.json and the old meaning.
    live = _serve_family_as_attack_class(_live(SPEC["version"]))
    rc = _run_main(monkeypatch, _without_live_statements(OLD_README), live)
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "  - family differs on " in out
    assert "  - attackClass differs on " in out


def test_main_notes_differing_fields_on_a_pull_request(monkeypatch, capsys):
    rc = _run_main(monkeypatch, OLD_README, _live("1.1"), event="pull_request")
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "NOTE: attackClass differs on " in out


# ------------------------------------------------------------------ the README paragraph

def test_the_old_readme_said_how_to_read_the_served_attack_class():
    assert CLASS_LINE is not None
    assert "no `family` field" in OLD_README.splitlines()[CLASS_LINE - 1]


def test_the_readme_paragraph_fails_once_one_technique_carries_a_family():
    live = _live("1.1")
    live["techniques"][0]["family"] = SPEC["techniques"][0]["family"]
    findings = CHK.readme_findings(OLD_README, live, SPEC)
    assert len(findings) == 1
    assert findings[0].startswith(f"README.md:{CLASS_LINE} says the live API serves the family")
