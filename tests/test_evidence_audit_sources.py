"""Exposure counts in EVIDENCE_AUDIT.md rows held to the rule link the source that states them.

T-6003 justified its Observed tier with "~75K exposed" OpenClaw gateways and named no source
for the figure. SOURCED lists the rows held to this rule: every count in the row's
justification (a number with a thousands separator, or one ending in K) must sit in a
sentence that carries an https link.

Two rules hold every row of the page. A finding number of a code review, a capital letter, a
hyphen and three digits such as C-004, stands only in a sentence that says
`one outside agent sandbox`: the page says what the review saw and does not name the product.
And the grade a row gives its technique is the `evidenceTier` that `matrix.json` gives it, so
a change of wording on the page moves no grade.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / "EVIDENCE_AUDIT.md"
SOURCED = ("T-6003",)
COUNT_RE = re.compile(r"~?\d+(?:\.\d+)?K\b|\b\d{1,3}(?:,\d{3})+\b")
LINK_RE = re.compile(r"\]\(https://[^)\s]+\)")
SENTENCE_RE = re.compile(r"(?<=\.)\s+")
FINDING_RE = re.compile(r"(?<![A-Za-z0-9-])[A-Z]-\d{3}(?!\d)")
SANDBOX = ("one outside agent sandbox", "One outside agent sandbox")
ROW_RE = re.compile(r"^\| (T-\d{4}) \|")


def unsourced_counts(text: str) -> list:
    """Return each count in text that sits in a sentence with no https link."""
    return [count for sentence in SENTENCE_RE.split(text) if not LINK_RE.search(sentence)
            for count in COUNT_RE.findall(sentence)]


def unnamed_findings(text: str) -> list:
    """Return each finding number in text whose sentence does not say SANDBOX."""
    return [number for sentence in SENTENCE_RE.split(text)
            if not any(words in sentence for words in SANDBOX)
            for number in FINDING_RE.findall(sentence)]


def audit_rows() -> list:
    """Return (technique id, grade, justification) for each technique row of the page."""
    rows = []
    for line in AUDIT.read_text(encoding="utf-8").splitlines():
        if ROW_RE.match(line):
            # The justification may hold a pipe, as in "curl|sh": split off three cells only.
            cells = [cell.strip() for cell in line.strip().strip("|").split("|", 3)]
            assert len(cells) == 4, f"{cells[0]}: {len(cells)} cells, expected 4"
            rows.append((cells[0], cells[2], cells[3]))
    return rows


def justification(tid: str) -> str:
    rows = [line for line in AUDIT.read_text(encoding="utf-8").splitlines()
            if line.startswith(f"| {tid} |")]
    assert len(rows) == 1, f"{tid}: {len(rows)} rows in EVIDENCE_AUDIT.md"
    cells = [cell.strip() for cell in rows[0].strip().strip("|").split("|")]
    assert len(cells) == 4, f"{tid}: {len(cells)} cells, expected 4"
    return cells[3]


def test_unlinked_count_is_reported():
    text = ("OpenClaw gateway configs modifiable without auth (~75K exposed). "
            "NemoClaw config files world-readable.")
    assert unsourced_counts(text) == ["~75K"]


def test_linked_count_passes():
    text = ("A sweep counted 40,214 instances, 23,505 with panels "
            "([report](https://example.org/report)). Config files world-readable.")
    assert unsourced_counts(text) == []


@pytest.mark.parametrize("tid", SOURCED)
def test_sourced_rows_link_every_count(tid):
    assert unsourced_counts(justification(tid)) == [], justification(tid)


def test_finding_number_stands_only_with_one_outside_agent_sandbox():
    """A finding number such as C-004 stands only in a sentence that says
    `one outside agent sandbox`."""
    lines = AUDIT.read_text(encoding="utf-8").splitlines()
    failures = []
    for number, line in enumerate(lines, start=1):
        row = ROW_RE.match(line)
        where = row.group(1) if row else f"EVIDENCE_AUDIT.md:{number}"
        failures += [f"{where}: {finding} stands in a sentence without `{SANDBOX[0]}`"
                     for finding in unnamed_findings(line)]
    assert failures == []
    # The rule has something to hold: the page cites findings by number.
    assert any(FINDING_RE.search(text) for _, _, text in audit_rows())


def test_audit_grade_equals_matrix_grade():
    """Every technique's grade in the audit equals its grade in the matrix data."""
    matrix = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))
    expected = {t["id"]: t["evidenceTier"] for t in matrix["techniques"]}
    rows = audit_rows()
    ids = [tid for tid, _, _ in rows]
    assert sorted(ids) == sorted(expected), "the audit has one row for each technique"
    assert [f"{tid}: the audit says {grade}, matrix.json says {expected[tid]}"
            for tid, grade, _ in rows if grade != expected[tid].upper()] == []
