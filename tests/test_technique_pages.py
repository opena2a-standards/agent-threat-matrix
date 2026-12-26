"""Technique and tactic page checker tests.

Every case runs scripts/check_technique_pages.py against a scratch copy of matrix.json,
techniques/, tactics/ and docs/data-sources.md so the committed files are never perturbed.
The shipped tree must be green. Each data line a technique page shares with matrix.json, and
each row of a tactic page's technique table, is then changed in one place: the checker must
go red naming the page and the line, and ``--fix`` must restore the shipped text. The checker
used to compare only the Attack Class and OASB Controls lines, so a class move in the data left
the HMA Checks line, the References class link and the tactic tables on the old values while
CI stayed green. The Mitigation section, rendered from ``oasbControls`` with the OASB-1 control
titles pinned in related-projects.json, the absent Severity line, the Evidence Gap line
every adapted page carries and the Data Sources line of a technique that maps a data source
are checked the same way. So are the Evidence lines of the References section, one per
``evidence`` entry directly under the Tactic link: the entries reached the STIX bundle while
every References section linked only the technique's attack class and tactic pages. So is
docs/data-sources.md, rendered in full from the data source vocabulary and the techniques
that map none.

scripts/sync_wild_prevalence.py rewrites the honeypot-telemetry entries each time it writes a
period, so the Evidence line cases write the entries whose lines they change into their
scratch copy rather than finding them in the tree, and a test runs each of them on copies of
trees the sync wrote samples into on T-1001 alone, on every technique and on none.
"""

import functools
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import date, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "scripts/check_technique_pages.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_technique_pages", ROOT / SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CHK = _load_checker()


def scratch_tree(source: Path = ROOT, td: Path = None) -> Path:
    """Copy the files the checker reads from the tree at source into td, an empty directory,
    or into a new temporary directory."""
    td = td or Path(tempfile.mkdtemp(prefix="atm-pages-"))
    (td / "scripts").mkdir()
    shutil.copy(source / SCRIPT, td / SCRIPT)
    shutil.copy(source / "matrix.json", td / "matrix.json")
    shutil.copy(source / "related-projects.json", td / "related-projects.json")
    shutil.copytree(source / "techniques", td / "techniques")
    shutil.copytree(source / "tactics", td / "tactics")
    (td / "docs").mkdir()
    shutil.copy(source / CHK.DATA_SOURCES_PAGE, td / CHK.DATA_SOURCES_PAGE)
    return td


def run_checker(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["python3", str(root / SCRIPT), *args],
                          capture_output=True, text=True, timeout=120)


def mutate(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"mutation target must occur exactly once: {old!r}"
    path.write_text(text.replace(old, new), encoding="utf-8")


@pytest.fixture
def tree():
    td = scratch_tree()
    yield td
    shutil.rmtree(td, ignore_errors=True)


@pytest.fixture
def source() -> Path:
    """The tree a case reads without writing it: the committed one. The test at the end of
    this file runs such a case on copies of trees the sync wrote."""
    return ROOT


def test_shipped_tree_is_green():
    result = run_checker(ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("OK: 61 technique pages and 9 tactic pages agree with matrix.json")


# (page, label, shipped text, stale text). Each shipped text occurs once on its page.
TECHNIQUE_MUTATIONS = [
    ("T-1006", "Title", "# T-1006: Agent Card Discovery", "# T-1006: Agent Card Lookup"),
    ("T-1006", "Tactic", "**Tactic:** reconnaissance", "**Tactic:** collection"),
    ("T-1006", "Family", "**Family:** A2A-EXPOSE", "**Family:** AGENT-IMPERSONATE"),
    # The label the line carried while matrix.json named the family attackClass, with the
    # right family and with the technique's canonical class: neither is left standing.
    ("T-1006", "Family", "**Family:** A2A-EXPOSE", "**Attack Class:** A2A-EXPOSE"),
    ("T-1006", "Family", "**Family:** A2A-EXPOSE", "**Attack Class:** lateral_movement"),
    ("T-1006", "Description",
     "Discover A2A agent cards to map agent identities, capabilities, and trust relationships",
     "Discover A2A agent cards"),
    ("T-1006", "DVAA Validation", "- **DVAA Validation:** Orchestrator /a2a/agent-card",
     "- **DVAA Validation:** Orchestrator /agent-card"),
    ("T-1006", "HMA Checks", "- **HMA Checks:** A2A-001, A2A-002", "- **HMA Checks:** AIM-001, AIM-002"),
    ("T-1006", "OASB Controls", "- **OASB Controls:** 7.1, 7.2, 7.3, 7.4", "- **OASB Controls:** 7.1"),
    ("T-1006", "Evidence Tier", "- **Evidence Tier:** observed", "- **Evidence Tier:** validated"),
    ("T-1006", "References family",
     "- Family: [A2A-EXPOSE](../attack-classes/A2A-EXPOSE.md)",
     "- Family: [AGENT-IMPERSONATE](../attack-classes/AGENT-IMPERSONATE.md)"),
    ("T-1006", "References family",
     "- Family: [A2A-EXPOSE](../attack-classes/A2A-EXPOSE.md)",
     "- Attack Class: [A2A-EXPOSE](../attack-classes/A2A-EXPOSE.md)"),
    ("T-9006", "References family",
     "- Family: [NEMO-SUPPLY-CHAIN](../attack-classes/NEMO-SUPPLY-CHAIN.md)",
     "- Family: [ORG-SKILL-SPREAD](../attack-classes/ORG-SKILL-SPREAD.md)"),
    ("T-1006", "References tactic", "- Tactic: [reconnaissance](../tactics/reconnaissance.md)",
     "- Tactic: [collection](../tactics/collection.md)"),
]


@pytest.mark.parametrize("tid,label,shipped,stale", TECHNIQUE_MUTATIONS,
                         ids=[f"{m[0]}-{m[1]}" for m in TECHNIQUE_MUTATIONS])
def test_stale_technique_line_is_red_and_fixed(tree, tid, label, shipped, stale):
    page = tree / "techniques" / f"{tid}.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, shipped, stale)

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"{tid}: {label} line is '{stale}', matrix.json says '{shipped}'" in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 0, fixed.stdout
    assert page.read_text(encoding="utf-8") == before
    assert run_checker(tree).returncode == 0


def test_missing_technique_line_is_red(tree):
    mutate(tree / "techniques" / "T-5002.md", "- **HMA Checks:** A2A-001, A2A-002\n", "")
    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-5002: page has no 'HMA Checks' line" in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 1, "--fix cannot invent the line's place, so it stays red"
    assert "FAIL: could not rewrite 1" in fixed.stdout


def test_duplicate_technique_line_is_red(tree):
    mutate(tree / "techniques" / "T-5002.md", "- **HMA Checks:** A2A-001, A2A-002\n",
           "- **HMA Checks:** A2A-001, A2A-002\n- **HMA Checks:** AIM-001, AIM-002\n")
    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-5002: page has 2 'HMA Checks' lines" in result.stdout
    assert run_checker(tree, "--fix").returncode == 1


# Code examples whose lines look like the page's data lines. A shell comment used to be
# counted as a second Title line.
FENCED_EXAMPLES = (
    "```sh\n"
    "# list the agent card a host serves\n"
    "curl -s https://agent.example/.well-known/agent.json\n"
    "```\n"
    "\n"
    "~~~markdown\n"
    "# T-1006: Agent Card Lookup\n"
    "\n"
    "## Description\n"
    "\n"
    "Discover A2A agent cards\n"
    "\n"
    "- **HMA Checks:** AIM-001\n"
    "- Tactic: [collection](../tactics/collection.md)\n"
    "~~~\n"
    "\n"
)


def test_lines_inside_fenced_code_blocks_are_not_data_lines(tree):
    page = tree / "techniques" / "T-1006.md"
    mutate(page, "## Mitigation\n", FENCED_EXAMPLES + "## Mitigation\n")
    before = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 0, result.stdout
    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_stale_line_beside_a_fenced_code_block_is_red_and_fixed(tree):
    page = tree / "techniques" / "T-1006.md"
    mutate(page, "## Mitigation\n", FENCED_EXAMPLES + "## Mitigation\n")
    before = page.read_text(encoding="utf-8")
    mutate(page, "- **HMA Checks:** A2A-001, A2A-002\n", "- **HMA Checks:** AIM-001, AIM-002\n")

    result = run_checker(tree)
    assert result.returncode == 1
    assert ("T-1006: HMA Checks line is '- **HMA Checks:** AIM-001, AIM-002', "
            "matrix.json says '- **HMA Checks:** A2A-001, A2A-002'") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


# Blocks whose inner lines look like a closing fence and are not one, as in CommonMark: a
# fence closes on a line of the same character, at least as long as the opening fence, with
# nothing after it. Each block holds a second HMA Checks line that must stay code.
STILL_FENCED = [
    ("a shorter backtick line in a four-backtick block",
     "````markdown\n```\n- **HMA Checks:** AIM-001\n```\n````\n\n"),
    ("a tilde line in a backtick block",
     "```text\n~~~\n- **HMA Checks:** AIM-001\n~~~\n```\n\n"),
    ("a backtick line in a tilde block",
     "~~~text\n```\n- **HMA Checks:** AIM-001\n```\n~~~\n\n"),
    ("a longer backtick line with text after it",
     "```sh\n````  run\n- **HMA Checks:** AIM-001\n```\n\n"),
    ("a backtick line with an info string",
     "```sh\n```python\n- **HMA Checks:** AIM-001\n```\n\n"),
]


@pytest.mark.parametrize("block", [b for _, b in STILL_FENCED], ids=[n for n, _ in STILL_FENCED])
def test_a_line_that_does_not_close_the_fence_leaves_the_block_open(tree, block):
    page = tree / "techniques" / "T-1006.md"
    mutate(page, "## Mitigation\n", block + "## Mitigation\n")
    before = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 0, result.stdout
    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_an_unclosed_fence_runs_to_the_end_of_the_page(tree):
    page = tree / "techniques" / "T-1006.md"
    text = page.read_text(encoding="utf-8")
    page.write_text(text + "\n```\n- **HMA Checks:** AIM-001\n", encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 0, result.stdout


def test_an_unclosed_fence_hides_the_data_lines_after_it(tree):
    mutate(tree / "techniques" / "T-1006.md", "## Evidence\n", "```\n\n## Evidence\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1006: page has no 'Evidence Tier' line" in result.stdout
    assert "T-1006: page has no 'References tactic' line" in result.stdout


# Lines that CommonMark does not treat as an opening fence: backticks followed by a
# backtick in the info string are an inline code span, and U+2028 or a form feed does not
# end a line. The data line after each is still a data line of the page.
NOT_A_FENCE = [
    ("a backtick in the info string", "```x`y\n"),
    ("a line separator before the backticks", "Example\u2028```\n"),
    ("a form feed before the backticks", "Example\x0c```\n"),
]


@pytest.mark.parametrize("opener", [o for _, o in NOT_A_FENCE], ids=[n for n, _ in NOT_A_FENCE])
def test_a_line_that_is_not_a_fence_does_not_hide_the_data_lines_after_it(tree, opener):
    page = tree / "techniques" / "T-1006.md"
    text = page.read_text(encoding="utf-8")
    page.write_text(text + "\n" + opener + "- **HMA Checks:** WRONG-001\n", encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1006: page has 2 'HMA Checks' lines" in result.stdout


# Blocks that CommonMark ends, or never reads as a fence, before the data line after them,
# so that line is still a data line of the page. A fence inside a list item or a block
# quote ends with it, at the first line that does not continue it, and a fence line inside
# an HTML comment opens nothing. Every case but the block quote used to be read as a fence
# running to the end of the page, which hid the data line.
ENDED_BEFORE_THE_DATA_LINE = [
    ("a fence in a list item", "- step\n  ```sh\n  run\n"),
    ("a fence in a list item after a lazy line", "- step\ncontinued\n  ```sh\n  run\n"),
    ("a fence in a block quote", "> ```sh\n> run\n"),
    ("a fence line in an HTML comment", "<!--\n```\n-->\n"),
    # An item whose first line is blank ends at a second blank line, so the comment is not
    # in the item and does not end at the unindented fence line.
    ("a comment after an item that starts blank", "-\n\n  <!--\n```\n-->\n"),
    # An ordered item that interrupts a paragraph must start at 1, so "2." is paragraph
    # text and the comment is not in an item.
    ("a comment after an ordered line that continues a paragraph",
     "Some text\n2. step\n   <!--\n```\n-->\n"),
    # A comment line starts a block, so it ends the list item instead of continuing its
    # paragraph lazily, and the fence line inside the comment opens nothing.
    ("a fence line in a comment that ends a list item", "- step\n<!--\n```\n-->\n"),
    # A line indented four columns is indented code, not a paragraph, so an ordered item
    # after it may start at 2 and holds the fence. The page ends in a list item, which the
    # indented line would continue, so a paragraph ends that item first.
    ("a fence in an ordered item after indented code",
     "Notes\n\n    code\n2. step\n   ```\n"),
    # Five spaces after a marker start indented code one column after the marker, so the
    # item's content is two columns in and the fence is in the item.
    ("a fence in an item whose text starts with indented code", "-     code\n  ```\n"),
    # A tab reaches column four, so the tab-indented line continues the item.
    ("a fence in an item continued by a tab-indented line", "- step\n\n\tmore\n  ```\n"),
]

# Fences closed before the data line after them, by a line of the opening character at
# least as long as the opening run, with nothing after it but spaces, tabs or a carriage
# return, and up to three spaces before it.
CLOSED_BEFORE_THE_DATA_LINE = [
    ("a closing fence as long as the opening one", "```sh\nrun\n```\n"),
    ("a closing fence longer than the opening one", "```sh\nrun\n`````\n"),
    ("a tilde fence closed by tildes", "~~~sh\nrun\n~~~~\n"),
    ("a closing fence followed by spaces", "```sh\nrun\n```   \n"),
    ("a closing fence followed by a tab", "```sh\nrun\n```\t\n"),
    ("a closing fence that ends in a carriage return", "```sh\r\nrun\r\n```\r\n"),
    ("a closing fence indented three spaces", "```sh\nrun\n   ```\n"),
]


@pytest.mark.parametrize("block",
                         [b for _, b in ENDED_BEFORE_THE_DATA_LINE + CLOSED_BEFORE_THE_DATA_LINE],
                         ids=[n for n, _ in ENDED_BEFORE_THE_DATA_LINE + CLOSED_BEFORE_THE_DATA_LINE])
def test_a_block_that_ends_before_a_data_line_does_not_hide_it(tree, block):
    page = tree / "techniques" / "T-1006.md"
    text = page.read_text(encoding="utf-8")
    page.write_text(text + "\n" + block + "- **HMA Checks:** WRONG-001\n", encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1006: page has 2 'HMA Checks' lines" in result.stdout


# Fences that CommonMark keeps open over the data line after them, so that line is code.
STILL_OPEN_AT_THE_DATA_LINE = [
    # A comment in a list item ends with the item, so the unindented fence line opens a fence.
    ("a fence after a comment in a list item", "- <!--\n```\n"),
    # A fence is not paragraph text, so it ends the list item instead of continuing it.
    ("a fence after a lazy line of a list item", "- step\ncontinued\n```\n"),
    # A closing fence has at most three spaces of indentation.
    ("a closing fence line indented four spaces", "```\n    ```\n"),
    # Three list markers with spaces between them are a thematic break, not three list
    # items, so the indented fence after it is not in an item.
    ("a fence after a thematic break made of list markers", "- - -\n  ```\n"),
    # A comment ends at the line that holds "-->", so the fence line after it opens a fence.
    ("a fence after a comment that ends on a later line", "<!--\n-->\n```\n"),
    ("a fence after a comment that ends on its first line", "<!-- note -->\n```\n"),
]


@pytest.mark.parametrize("block", [b for _, b in STILL_OPEN_AT_THE_DATA_LINE],
                         ids=[n for n, _ in STILL_OPEN_AT_THE_DATA_LINE])
def test_a_fence_still_open_at_a_data_line_hides_it(tree, block):
    page = tree / "techniques" / "T-1006.md"
    text = page.read_text(encoding="utf-8")
    page.write_text(text + "\n" + block + "- **HMA Checks:** AIM-001\n", encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 0, result.stdout


def hidden_lines(text: str) -> list[str]:
    """The lines of ``text`` that start inside a fenced code block."""
    spans = CHK.fenced_spans(text)
    hidden, offset = [], 0
    for line in text.split("\n"):
        if any(start <= offset < end for start, end in spans):
            hidden.append(line)
        offset += len(line) + 1
    return hidden


# (text, the lines fenced_spans must hide). A line in a list item or block quote starts with
# indentation or a ">" marker, and a data line is read only at the start of a line, so no
# page-level case can show whether the fence holding such a line was found; these cases
# read the spans directly.
HIDDEN_LINES = [
    ("a fence in a list item",
     "- step\n  ```\n  - **HMA Checks:** WRONG-001\n  ```\nafter\n",
     ["  ```", "  - **HMA Checks:** WRONG-001", "  ```"]),
    ("a fence that ends with its list item",
     "- step\n  ```\n  - **HMA Checks:** WRONG-001\nafter\n",
     ["  ```", "  - **HMA Checks:** WRONG-001"]),
    ("a fence in a block quote",
     "> ```\n> - **HMA Checks:** WRONG-001\n> ```\nafter\n",
     ["> ```", "> - **HMA Checks:** WRONG-001", "> ```"]),
    ("a fence that ends with its block quote",
     "> ```\n> - **HMA Checks:** WRONG-001\nafter\n",
     ["> ```", "> - **HMA Checks:** WRONG-001"]),
    # A marker has at most three spaces before it, so each of these lines is indented code
    # and opens no container for the fence line after it to sit in.
    ("a list marker indented four columns", "    - step\n\n      ```\n      code\n", []),
    ("a block quote marker indented four columns", "    > ```\n    > code\n", []),
]


@pytest.mark.parametrize("text,hidden", [(t, h) for _, t, h in HIDDEN_LINES],
                         ids=[n for n, _, _ in HIDDEN_LINES])
def test_fenced_spans_hide_exactly_the_lines_of_each_fence(text, hidden):
    assert hidden_lines(text) == hidden


def test_a_line_indented_four_spaces_opens_no_fence(tree):
    # Four spaces of indentation make indented code, not a fence, so the data line after it
    # is still a data line of the page.
    mutate(tree / "techniques" / "T-1006.md", "## Mitigation\n",
           "## Mitigation\n\n    ```\n- **HMA Checks:** WRONG-001\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1006: page has 2 'HMA Checks' lines" in result.stdout


def test_many_fenced_blocks_cost_linear_time():
    blocks = 16000
    text = "# t\n```\n# t\n```\n" * blocks
    title = next(regex for label, regex, _ in CHK.FIELDS if label == "Title")
    started = time.perf_counter()
    found = CHK.find_lines(title, text)
    assert time.perf_counter() - started < 2.0
    assert len(found) == blocks


def test_deeply_nested_list_items_cost_linear_time():
    # A line of many list markers, each read once, and lines that continue every item.
    text = "- " * 20000 + "x\n" + ("1. " * 2000 + "y\n") + (" " * 6000 + "z\n") * 200
    started = time.perf_counter()
    CHK.fenced_spans(text)
    assert time.perf_counter() - started < 2.0


def test_dvaa_line_on_a_technique_without_one_in_the_data_is_red_and_fixed(tree):
    page = tree / "techniques" / "T-8003.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, "No documented procedures yet.", "- **DVAA Validation:** dns tunnel")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-8003: page has a 'DVAA Validation' line, matrix.json has none" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_dvaa_added_to_the_data_is_red_and_fixed(tree):
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-8003")
    technique["dvaaValidation"] = "dns tunnel"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-8003: page has no 'DVAA Validation' line" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-8003.md").read_text(encoding="utf-8")
    assert "- **DVAA Validation:** dns tunnel" in page
    assert "No documented procedures yet." not in page
    assert run_checker(tree).returncode == 0


def test_dvaa_added_to_the_data_leaves_a_placeholder_inside_a_fenced_block_alone(tree):
    example = "```markdown\nNo documented procedures yet.\n```\n\n"
    mutate(tree / "techniques" / "T-8003.md", "## Procedure Examples\n",
           example + "## Procedure Examples\n")
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-8003")
    technique["dvaaValidation"] = "dns tunnel"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-8003.md").read_text(encoding="utf-8")
    assert example + "## Procedure Examples\n\n- **DVAA Validation:** dns tunnel\n" in page
    assert page.count("No documented procedures yet.") == 1
    assert run_checker(tree).returncode == 0


# (tactic page, shipped row, stale row)
TACTIC_MUTATIONS = [
    ("reconnaissance",
     "| [T-1006](../techniques/T-1006.md) | Agent Card Discovery | observed | A2A-EXPOSE |",
     "| [T-1006](../techniques/T-1006.md) | Agent Card Discovery | observed | AGENT-IMPERSONATE |"),
    ("lateral-movement",
     "| [T-5002](../techniques/T-5002.md) | A2A Agent Pivoting | validated | A2A-EXPOSE |",
     "| [T-5002](../techniques/T-5002.md) | A2A Agent Pivoting | adapted | A2A-EXPOSE |"),
    ("impact",
     "| [T-9006](../techniques/T-9006.md) | Supply Chain Compromise | observed | NEMO-SUPPLY-CHAIN |",
     "| [T-9006](../techniques/T-9006.md) | Supply Chain Compromise | observed | ORG-SKILL-SPREAD |"),
    ("impact", "**Kill Chain Stage:** 9", "**Kill Chain Stage:** 8"),
]


@pytest.mark.parametrize("tactic,shipped,stale", TACTIC_MUTATIONS,
                         ids=[f"{m[0]}-{i}" for i, m in enumerate(TACTIC_MUTATIONS)])
def test_stale_tactic_line_is_red_and_fixed(tree, tactic, shipped, stale):
    page = tree / "tactics" / f"{tactic}.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, shipped, stale)

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"tactics/{tactic}.md: " in result.stdout
    assert f"is '{stale}', matrix.json says '{shipped}'" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_missing_tactic_row_is_red_and_fixed(tree):
    page = tree / "tactics" / "impact.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, "| [T-9006](../techniques/T-9006.md) | Supply Chain Compromise | observed | NEMO-SUPPLY-CHAIN |\n", "")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "tactics/impact.md: line 18 is missing, matrix.json says '| [T-9006]" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_tactic_row_follows_a_class_move_in_the_data(tree):
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-5002")
    technique["family"] = "AGENT-IMPERSONATE"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "tactics/lateral-movement.md: line 14 is" in result.stdout
    assert "T-5002: References family line is" in result.stdout


def test_the_tactic_table_heads_its_last_column_family(tree):
    page = (tree / "tactics" / "lateral-movement.md").read_text(encoding="utf-8")
    assert "| ID | Name | Evidence tier | Family |" in page.splitlines()
    assert ("| [T-5002](../techniques/T-5002.md) | A2A Agent Pivoting | validated "
            "| A2A-EXPOSE |") in page.splitlines()


def test_the_canonical_attack_class_is_not_read_as_the_family(tree):
    # attackClass holds the technique's canonical class, which no page line renders; the
    # pages render the family. A class change alone leaves every page as it is.
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-5002")
    technique["attackClass"] = "persistence"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 0, result.stdout


# Every technique maps to one or more OASB controls, yet every page said "No documented
# mitigations yet." under Mitigation and printed an empty Severity line that no matrix.json
# field backs.
NO_MITIGATION = "No documented mitigations yet."
MITIGATION_SECTION_RE = re.compile(r"^## Mitigation\n(.*?)(?=^## |\Z)", re.M | re.S)
TECHNIQUES = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))["techniques"]
# The OASB-1 control titles pinned in related-projects.json. Before they were pinned, every
# section listed each control by its bare id, as "- OASB 1.1", and the checker passed it.
RELATED = json.loads((ROOT / "related-projects.json").read_text(encoding="utf-8"))
TITLES = RELATED["oasb"]["controlTitles"]
CONTROL_LINE_RE = re.compile(r"^- OASB (.*)$", re.M)


def titled(*controls: str) -> list[str]:
    """What CONTROL_LINE_RE reads from the lines that list these controls with their titles."""
    return [f"{control}: {TITLES[control]}" for control in controls]


def edit_related(root: Path, change) -> None:
    """Apply change to the parsed related-projects.json under root and write it back."""
    path = root / "related-projects.json"
    related = json.loads(path.read_text(encoding="utf-8"))
    change(related)
    path.write_text(json.dumps(related, indent=2) + "\n", encoding="utf-8")


def test_the_titles_cover_the_pinned_oasb_controls_and_every_mapped_one():
    # The titles were read from the release the controls and domains figures were read from.
    assert len(TITLES) == RELATED["oasb"]["controls"]
    assert len({control.split(".")[0] for control in TITLES}) == RELATED["oasb"]["domains"]
    assert all(isinstance(title, str) and title.strip() for title in TITLES.values())
    assert {c for t in TECHNIQUES for c in t["oasbControls"]} <= set(TITLES)


def test_no_shipped_page_says_no_mitigation_is_documented():
    pages = sorted((ROOT / "techniques").glob("*.md"))
    assert pages
    assert [p.name for p in pages if NO_MITIGATION in p.read_text(encoding="utf-8")] == []


def test_no_shipped_page_prints_a_severity_line():
    pages = sorted((ROOT / "techniques").glob("*.md"))
    assert [p.name for p in pages
            if re.search(r"^\*\*Severity:\*\*", p.read_text(encoding="utf-8"), re.M)] == []


@pytest.mark.parametrize("technique", TECHNIQUES, ids=[t["id"] for t in TECHNIQUES])
def test_mitigation_section_names_every_mapped_control_in_order_with_its_title(technique):
    text = (ROOT / "techniques" / f"{technique['id']}.md").read_text(encoding="utf-8")
    found = MITIGATION_SECTION_RE.search(text)
    assert found, "page has a Mitigation section"
    assert CONTROL_LINE_RE.findall(found.group(1)) == titled(*technique["oasbControls"])


# A line the pages carried before the titles, and two near misses of the titled line.
UNTITLED_LINES = ["- OASB 1.1", "- OASB 1.1: Agent Identity",
                  f"- OASB 1.1 {TITLES['1.1']}"]


@pytest.mark.parametrize("stale", UNTITLED_LINES)
def test_a_control_listed_without_its_title_is_red_and_fixed(tree, stale):
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, f"- OASB 1.1: {TITLES['1.1']}\n", stale + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert ("T-1001: Mitigation section does not list the OASB controls matrix.json maps "
            "(1.1, 1.2, 1.3, 1.4, 10.5) with their titles in related-projects.json") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before
    assert run_checker(tree).returncode == 0


def test_mitigation_follows_a_title_change_in_related_projects_json(tree):
    edit_related(tree, lambda r: r["oasb"]["controlTitles"].update({"7.1": "Agent Authentication"}))
    users = [t["id"] for t in TECHNIQUES if "7.1" in t["oasbControls"]]
    assert users

    result = run_checker(tree)
    assert result.returncode == 1
    assert result.stdout.count("Mitigation section does not list") == len(users), result.stdout
    for tid in users:
        assert f"  - {tid}: Mitigation section does not list the OASB controls" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    for tid in users:
        text = (tree / "techniques" / f"{tid}.md").read_text(encoding="utf-8")
        section = MITIGATION_SECTION_RE.search(text).group(1)
        assert "7.1: Agent Authentication" in CONTROL_LINE_RE.findall(section)
    assert run_checker(tree).returncode == 0


def test_a_mapped_control_with_no_title_is_red_and_left_alone(tree):
    edit_related(tree, lambda r: r["oasb"]["controlTitles"].pop("10.5"))
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert ("T-1001: matrix.json maps OASB control 10.5, which related-projects.json gives no "
            "title under oasb.controlTitles") in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 1, "--fix has no title to write, so it stays red"
    assert "FAIL: could not rewrite" in fixed.stdout
    assert page.read_text(encoding="utf-8") == before


def test_controls_with_no_title_are_named_beside_a_missing_section(tree):
    # The OASB 11.1 to 11.4 the pages once cited do not exist in the shipped OASB-1 set.
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-1006")
    technique["oasbControls"] = ["7.1", "11.1", "11.2"]
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    page = tree / "techniques" / "T-1006.md"
    page.write_text(MITIGATION_SECTION_RE.sub("", page.read_text(encoding="utf-8"), count=1),
                    encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert ("T-1006: matrix.json maps OASB controls 11.1, 11.2, which related-projects.json "
            "gives no title under oasb.controlTitles") in result.stdout
    assert "T-1006: page has no '## Mitigation' section" in result.stdout


def _set_oasb(value):
    return lambda r: r.update({"oasb": value})


def _set_titles(value):
    return lambda r: r["oasb"].update({"controlTitles": value})


def _set_title(control, value):
    return lambda r: r["oasb"]["controlTitles"].update({control: value})


def _write(raw: bytes):
    return lambda path: path.write_bytes(raw)


# (name, what make(path) leaves at related-projects.json, the one line the check prints)
RELATED_CASES = [
    ("missing", lambda path: path.unlink(),
     "FAIL: related-projects.json is missing or does not parse: no such file"),
    ("syntax error", _write(b"{"),
     "FAIL: related-projects.json is missing or does not parse: Expecting property name "
     "enclosed in double quotes: line 1 column 2 (char 1)"),
    ("an array", _write(b"[]\n"),
     "FAIL: related-projects.json parses but has the wrong shape: the top level is an array, "
     "not an object"),
    ("no oasb key", lambda path: edit_related(path.parent, lambda r: r.pop("oasb")),
     "FAIL: related-projects.json parses but has the wrong shape: the top level has no oasb key"),
    ("oasb a string", lambda path: edit_related(path.parent, _set_oasb("OASB-1")),
     "FAIL: related-projects.json parses but has the wrong shape: oasb is a string, not an object"),
    ("no controlTitles",
     lambda path: edit_related(path.parent, lambda r: r["oasb"].pop("controlTitles")),
     "FAIL: related-projects.json parses but has the wrong shape: oasb has no controlTitles"),
    ("controlTitles an array", lambda path: edit_related(path.parent, _set_titles([])),
     "FAIL: related-projects.json parses but has the wrong shape: oasb.controlTitles is an "
     "array, not an object"),
    ("a title that is a number", lambda path: edit_related(path.parent, _set_title("1.1", 1)),
     'FAIL: related-projects.json parses but has the wrong shape: oasb.controlTitles["1.1"] is '
     "a number, not a string"),
    ("a title that is null", lambda path: edit_related(path.parent, _set_title("10.5", None)),
     'FAIL: related-projects.json parses but has the wrong shape: oasb.controlTitles["10.5"] is '
     "null, not a string"),
]


@pytest.mark.parametrize("args", [(), ("--fix",)], ids=["check", "fix"])
@pytest.mark.parametrize("make, line", [case[1:] for case in RELATED_CASES],
                         ids=[case[0] for case in RELATED_CASES])
def test_a_related_projects_json_the_check_cannot_use_is_reported_in_one_line(tree, make, line, args):
    # A stale page that --fix would rewrite, to show that nothing is written.
    mutate(tree / "techniques" / "T-1001.md", f"- OASB 1.1: {TITLES['1.1']}\n", "- OASB 1.1\n")
    pages = {p: p.read_bytes() for p in sorted(tree.rglob("*.md"))}
    make(tree / "related-projects.json")

    result = run_checker(tree, *args)
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout == ""
    assert result.stderr.splitlines() == [line]
    assert {p: p.read_bytes() for p in sorted(tree.rglob("*.md"))} == pages


def test_placeholder_mitigation_is_red_and_fixed(tree):
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")
    found = MITIGATION_SECTION_RE.search(before)
    page.write_text(before[:found.start(1)] + f"\n{NO_MITIGATION}\n\n" + before[found.end(1):],
                    encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert ("T-1001: Mitigation section does not list the OASB controls matrix.json maps "
            "(1.1, 1.2, 1.3, 1.4, 10.5)") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before
    assert run_checker(tree).returncode == 0


def test_mitigation_follows_a_control_change_in_the_data(tree):
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-1006")
    technique["oasbControls"] = ["7.1"]
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-1006: Mitigation section does not list the OASB controls matrix.json maps (7.1)" \
        in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    section = MITIGATION_SECTION_RE.search((tree / "techniques" / "T-1006.md").read_text(encoding="utf-8"))
    assert CONTROL_LINE_RE.findall(section.group(1)) == titled("7.1")


def test_severity_line_is_red_and_dropped(tree):
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, "**Tactic:** reconnaissance\n", "**Tactic:** reconnaissance\n**Severity:** \n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1001: page has a Severity line, and matrix.json has no severity field" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_severity_line_inside_a_fenced_block_is_not_a_data_line(tree):
    page = tree / "techniques" / "T-1001.md"
    mutate(page, "## Mitigation\n", "```markdown\n**Severity:** high\n```\n\n## Mitigation\n")
    assert run_checker(tree).returncode == 0


def test_missing_mitigation_section_is_red(tree):
    page = tree / "techniques" / "T-1001.md"
    page.write_text(MITIGATION_SECTION_RE.sub("", page.read_text(encoding="utf-8"), count=1),
                    encoding="utf-8")
    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-1001: page has no '## Mitigation' section" in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 1, "--fix cannot invent the section's place, so it stays red"
    assert "FAIL: could not rewrite 1" in fixed.stdout


def test_mitigation_section_holding_a_fence_is_red_and_left_alone(tree):
    # An unclosed fence carries the rest of the page into the section; rewriting the section
    # would delete the Evidence and References sections behind it.
    page = tree / "techniques" / "T-1001.md"
    mutate(page, "## Mitigation\n\n", "## Mitigation\n\n```\n")
    before = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-1001: Mitigation section does not list the OASB controls" in result.stdout

    assert run_checker(tree, "--fix").returncode == 1
    assert page.read_text(encoding="utf-8") == before


def test_heading_inside_a_fenced_block_does_not_end_the_mitigation_section(tree):
    page = tree / "techniques" / "T-1001.md"
    line = f"- OASB 10.5: {TITLES['10.5']}\n"
    mutate(page, line, line + "\n```markdown\n## Evidence\n```\n")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-1001: Mitigation section does not list the OASB controls" in result.stdout


def test_rendered_section_for_a_technique_without_controls_keeps_the_placeholder():
    assert CHK.expected_mitigation({"oasbControls": []}, TITLES) == NO_MITIGATION
    rendered = CHK.expected_mitigation({"oasbControls": ["1.1", "10.5"]}, TITLES)
    assert CONTROL_LINE_RE.findall(rendered) == ["1.1: Agent Cryptographic Identity",
                                                 "10.5: Recovery and Rollback"]
    assert NO_MITIGATION not in rendered


# The adapted pages showed only "Evidence Tier: adapted" while EVIDENCE_AUDIT.md said each
# page stated the gap.
GAP_LINE_RE = re.compile(r"^- \*\*Evidence Gap:\*\*.*\n", re.M)


@pytest.mark.parametrize("technique", TECHNIQUES, ids=[t["id"] for t in TECHNIQUES])
def test_adapted_page_states_the_gap_and_no_other_page_does(technique):
    text = (ROOT / "techniques" / f"{technique['id']}.md").read_text(encoding="utf-8")
    gap = re.findall(r"^- \*\*Evidence Gap:\*\* (.*)$", text, re.M)
    if technique["evidenceTier"] == "adapted":
        assert len(gap) == 1
        assert "no agent-specific observation and no lab reproduction" in gap[0]
    else:
        assert gap == []


@pytest.mark.parametrize("technique", TECHNIQUES, ids=[t["id"] for t in TECHNIQUES])
def test_procedure_examples_name_the_lab_scenario_matrix_json_carries(technique):
    text = (ROOT / "techniques" / f"{technique['id']}.md").read_text(encoding="utf-8")
    listed = re.findall(r"^- \*\*DVAA Validation:\*\* (.*)$", text, re.M)
    assert listed == ([technique["dvaaValidation"]] if technique["dvaaValidation"] else [])


def test_adapted_page_without_the_gap_is_red_and_fixed(tree):
    page = tree / "techniques" / "T-9004.md"
    before = page.read_text(encoding="utf-8")
    page.write_text(GAP_LINE_RE.sub("", before), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-9004: adapted page does not state its evidence gap" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_stale_gap_line_is_red_and_fixed(tree):
    page = tree / "techniques" / "T-8003.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, CHK.ADAPTED_GAP, "- **Evidence Gap:** none")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-8003: Evidence Gap line is '- **Evidence Gap:** none'" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_gap_line_on_a_page_that_is_not_adapted_is_red_and_dropped(tree):
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, "- **Evidence Tier:** observed\n", "- **Evidence Tier:** observed\n" + CHK.ADAPTED_GAP + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert ("T-1001: page has an Evidence Gap line, and matrix.json tier is 'observed', "
            "not adapted") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_two_gap_lines_are_red_and_left_for_a_hand_edit(tree):
    page = tree / "techniques" / "T-8003.md"
    mutate(page, CHK.ADAPTED_GAP + "\n", CHK.ADAPTED_GAP + "\n" + CHK.ADAPTED_GAP + "\n")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-8003: page has 2 'Evidence Gap' lines" in result.stdout
    assert run_checker(tree, "--fix").returncode == 1


def test_gap_line_follows_a_tier_change_in_the_data(tree):
    matrix_path = tree / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == "T-1001")
    technique["evidenceTier"] = "adapted"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1
    assert "T-1001: Evidence Tier line is" in result.stdout
    assert "T-1001: adapted page does not state its evidence gap" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-1001.md").read_text(encoding="utf-8")
    assert "- **Evidence Tier:** adapted\n" + CHK.ADAPTED_GAP + "\n" in page


# A vocabulary entry and two uses of it, as matrix.json carries them; the values are
# illustrative, and the page check reads the entry's id, name, description and readBy and the
# four mapping keys. map_data_sources puts the uses on T-1001 in place of its own. A case that
# needs a technique mapping none uses T-2009, which the shipped matrix.json leaves unmapped.
EXAMPLE_SOURCE = {"id": "example-log", "name": "Example request log", "description": "Example",
                  "readBy": [{"tool": "example-sensor", "repository": "example-org/example-sensor",
                              "commit": "0" * 40, "path": "src/example.ts", "line": 1}]}
EXAMPLE_MAPPINGS = [
    {"source": "example-log", "tool": "example-sensor", "kind": "sensorField", "ref": "path"},
    {"source": "example-log", "tool": "example-sensor", "kind": "check", "ref": "EX-001"},
]
EXAMPLE_LINE = ("- **Data Sources:** Example request log (example-sensor sensor field path, "
                "example-sensor check EX-001)")
EXAMPLE_ROW = ("| Example request log | `example-log` | Example | [example-sensor src/example.ts:1]"
               "(https://github.com/example-org/example-sensor/blob/" + "0" * 40
               + "/src/example.ts#L1) |")
T1001_CONTROLS = "- **OASB Controls:** 1.1, 1.2, 1.3, 1.4, 10.5"
UNMAPPED = "T-2009"
UNMAPPED_CONTROLS = "- **OASB Controls:** 3.1, 3.2, 8.1"
UNMAPPED_ROW = "| [T-2009](../techniques/T-2009.md) | Parser Differential Exploitation |"
SHIPPED = json.loads((ROOT / "matrix.json").read_text(encoding="utf-8"))
SHIPPED_MAPPED = sum(1 for t in SHIPPED["techniques"] if t.get("dataSources"))


def unmapped_in(root: Path) -> dict:
    """T-2009 as matrix.json under root carries it, asserted to map no data source."""
    matrix = json.loads((root / "matrix.json").read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == UNMAPPED)
    assert not technique.get("dataSources"), f"{UNMAPPED} maps a data source; pick an unmapped technique"
    return technique


def map_data_sources(root: Path, mappings: list, vocabulary: list, tid: str = "T-1001") -> None:
    """Add ``vocabulary`` to the shipped vocabulary and give ``tid`` ``mappings`` in place of
    its own. Its page drops the Data Sources line its own mappings render, so the page carries
    none, as the page of a technique that maps none does."""
    matrix_path = root / "matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    technique = next(t for t in matrix["techniques"] if t["id"] == tid)
    names = {source["id"]: source["name"] for source in matrix["dataSources"]}
    shipped_line = CHK.render_data_sources(technique, names)
    if shipped_line is not None:
        mutate(root / "techniques" / f"{tid}.md", shipped_line + "\n", "")
    matrix["dataSources"] += vocabulary
    technique["dataSources"] = mappings
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")


def test_the_shipped_vocabulary_is_cited_and_shown_by_name_on_every_mapped_page():
    assert SHIPPED["dataSources"], "the data source vocabulary is empty"
    names = {source["id"]: source["name"] for source in SHIPPED["dataSources"]}
    for source in SHIPPED["dataSources"]:
        assert source["readBy"], f"{source['id']} cites no reading code"
    for technique in SHIPPED["techniques"]:
        line = CHK.render_data_sources(technique, names)
        if line is None:
            continue
        text = (ROOT / "techniques" / f"{technique['id']}.md").read_text(encoding="utf-8")
        assert line in text.splitlines(), technique["id"]
        for mapping in technique["dataSources"]:
            assert f"{names[mapping['source']]} (" in line and f"{mapping['source']} (" not in line


def test_the_data_sources_page_links_each_entry_to_the_line_it_cites():
    text = (ROOT / CHK.DATA_SOURCES_PAGE).read_text(encoding="utf-8")
    for source in SHIPPED["dataSources"]:
        for reader in source["readBy"]:
            url = (f"https://github.com/{reader['repository']}/blob/{reader['commit']}/"
                   f"{reader['path']}#L{reader['line']}")
            row = next((row for row in text.splitlines()
                        if row.startswith(f"| {source['name']} | `{source['id']}` |")), None)
            assert row is not None, source["id"]
            assert f"[{reader['tool']} {reader['path']}:{reader['line']}]({url})" in row


def test_the_data_sources_page_lists_exactly_the_techniques_that_map_none():
    text = (ROOT / CHK.DATA_SOURCES_PAGE).read_text(encoding="utf-8")
    listed = re.findall(r"^\| \[(T-\d{4}(?:\.\d{3})?)\]\(\.\./techniques/", text, re.M)
    assert listed == [t["id"] for t in SHIPPED["techniques"] if not t.get("dataSources")]
    assert UNMAPPED in listed


def test_a_stale_data_sources_page_is_red_and_fixed(tree):
    page = tree / CHK.DATA_SOURCES_PAGE
    shipped = page.read_text(encoding="utf-8")
    row = next(line for line in shipped.splitlines() if line.startswith(UNMAPPED_ROW))
    mutate(page, row + "\n", "")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"docs/data-sources.md: line {shipped.splitlines().index(row) + 1} is " in result.stdout
    assert f"matrix.json says '{row}'" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == shipped


def test_the_data_sources_page_follows_a_mapping_and_a_new_entry_in_the_data(tree):
    unmapped_in(tree)
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE], UNMAPPED)

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "docs/data-sources.md: line " in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    lines = (tree / CHK.DATA_SOURCES_PAGE).read_text(encoding="utf-8").splitlines()
    assert EXAMPLE_ROW in lines
    assert not any(line.startswith(UNMAPPED_ROW) for line in lines)
    assert run_checker(tree).returncode == 0


def test_the_data_sources_page_counts_and_links_the_runtime_controls():
    text = (ROOT / CHK.DATA_SOURCES_PAGE).read_text(encoding="utf-8")
    named = [t for t in SHIPPED["techniques"] if t.get("runtimeControls")]
    assert f"{len(named)} of {len(SHIPPED['techniques'])} techniques name a runtime control." in text.splitlines()
    for technique in named:
        for entry in technique["runtimeControls"]:
            url = f"https://github.com/{entry['repository']}/blob/{entry['commit']}/{entry['testPath']}"
            rows = [row for row in text.splitlines()
                    if row.startswith(f"| {entry['product']}: {entry['control']} |")
                    and f"[{technique['id']}]" in row]
            assert len(rows) == 1, technique["id"]
            assert f"[{entry['testPath']}]({url}), `{entry['testName']}`" in rows[0]


def test_the_data_sources_page_follows_the_runtime_controls_in_the_data(tree):
    path = tree / "matrix.json"
    matrix = json.loads(path.read_text(encoding="utf-8"))
    for technique in matrix["techniques"]:
        technique.pop("runtimeControls", None)
    path.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    assert run_checker(tree).returncode == 1
    assert run_checker(tree, "--fix").returncode == 0
    text = (tree / CHK.DATA_SOURCES_PAGE).read_text(encoding="utf-8")
    assert f"0 of {len(matrix['techniques'])} techniques name a runtime control." in text.splitlines()
    assert "| Runtime control |" not in text


def test_a_missing_data_sources_page_is_red_and_written(tree):
    page = tree / CHK.DATA_SOURCES_PAGE
    shipped = page.read_text(encoding="utf-8")
    page.unlink()

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "docs/data-sources.md: no page" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == shipped


def test_a_pipe_in_a_name_or_description_stays_in_its_cell():
    source = dict(EXAMPLE_SOURCE, name="Request | log", description="Read | parsed")
    matrix = {"dataSources": [source], "techniques": [dict(SHIPPED["techniques"][0], dataSources=[])]}
    text = CHK.render_data_sources_page(matrix)
    assert "| Request \\| log | `example-log` | Read \\| parsed | [example-sensor" in text


def test_a_mapped_data_source_is_red_until_the_page_names_it_and_fix_writes_it(tree):
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE])

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"T-1001: page has no 'Data Sources' line; matrix.json says '{EXAMPLE_LINE}'" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-1001.md").read_text(encoding="utf-8")
    assert T1001_CONTROLS + "\n" + EXAMPLE_LINE + "\n" in page
    assert "example-log" not in page
    result = run_checker(tree)
    assert result.returncode == 0, result.stdout
    assert f"{SHIPPED_MAPPED} of 61 technique pages carry a Data Sources line" in result.stdout


def test_a_data_sources_line_that_shows_the_source_id_is_red_and_fixed(tree):
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE])
    page = tree / "techniques" / "T-1001.md"
    by_id = EXAMPLE_LINE.replace("Example request log", "example-log")
    mutate(page, T1001_CONTROLS + "\n", T1001_CONTROLS + "\n" + by_id + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"T-1001: Data Sources line is '{by_id}', matrix.json says '{EXAMPLE_LINE}'" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    text = page.read_text(encoding="utf-8")
    assert EXAMPLE_LINE in text and by_id not in text


def test_a_data_sources_line_on_a_technique_that_maps_none_is_red_and_dropped(tree):
    unmapped_in(tree)
    page = tree / "techniques" / "T-2009.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, UNMAPPED_CONTROLS + "\n", UNMAPPED_CONTROLS + "\n" + EXAMPLE_LINE + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-2009: page has a Data Sources line, and matrix.json maps no data source" in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_a_source_the_vocabulary_does_not_hold_is_red_and_left_alone(tree):
    map_data_sources(tree, EXAMPLE_MAPPINGS, [])
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")

    result = run_checker(tree, "--fix")
    assert result.returncode == 1, result.stdout
    assert ("T-1001: matrix.json maps data source example-log, which the dataSources vocabulary "
            "does not hold, so the page has no name to show") in result.stdout
    assert page.read_text(encoding="utf-8") == before


# matrix.json carried an evidence entry on 26 techniques and the STIX bundle carried each one
# into its attack pattern, while the References section of every page linked only the
# technique's attack class and tactic pages.
REFERENCES_SECTION_RE = re.compile(r"^## References\n(.*?)(?=^## |\Z)", re.M | re.S)
EVIDENCE_LINE_RE = re.compile(r"^- Evidence: .*$", re.M)
ENDPOINT = "https://api.oa2a.org/api/v1/threat-matrix"
T2001_LINKS = ["- Family: [SOUL-INJECT](../attack-classes/SOUL-INJECT.md)",
               "- Tactic: [initial-access](../tactics/initial-access.md)"]
# The DVAA challenge T-2001's dvaaValidation names, L1-03, at the line of its key.
T2001_CHALLENGE = ("https://github.com/opena2a-org/damn-vulnerable-ai-agent/blob/"
                   "eb6f66cc40e5ce5743b27cf3fe33d52e5ac69014/src/challenges/index.js#L98")
TELEMETRY_NOTE = ("The wildPrevalence and wildSampleCount this endpoint served for the technique on "
                  "this date; they measure engagement with a honeypot, not a production attack rate.")
# The entries the Evidence line cases give T-2001 in their scratch copy, as T-2001 carried them
# when scripts/sync_wild_prevalence.py had written the read of 2026-10-19: the lab-reproduction
# entry citing that challenge, then the honeypot-telemetry entry of that read. The sync writes
# the telemetry entries from the samples each period serves, so the one T-2001 carries in the
# tree a case copies can carry another date and note, or be absent.
T2001_ENTRIES = [{"type": "lab-reproduction", "reference": T2001_CHALLENGE, "date": "2026-10-07"},
                 {"type": "honeypot-telemetry", "reference": ENDPOINT, "date": "2026-10-19",
                  "note": TELEMETRY_NOTE}]
T2001_EVIDENCE = f"- Evidence: honeypot-telemetry dated 2026-10-19, [{ENDPOINT}]({ENDPOINT}). {TELEMETRY_NOTE}"
T2001_LAB = f"- Evidence: lab-reproduction dated 2026-10-07, [{T2001_CHALLENGE}]({T2001_CHALLENGE})"
T2001_LISTED = f"lab-reproduction {T2001_CHALLENGE} 2026-10-07; honeypot-telemetry {ENDPOINT} 2026-10-19"
T2001_NOT_LISTED = (f"T-2001: References section does not list the evidence entries matrix.json "
                    f"carries ({T2001_LISTED}), one Evidence line each in order directly under the "
                    f"Tactic link")
T1001_TACTIC = "- Tactic: [reconnaissance](../tactics/reconnaissance.md)\n"
ADDED_ENTRY = {"type": "publication", "reference": "https://example.org/post", "date": "2026-10-20"}


def evidence_line(entry: dict) -> str:
    """An entry's Evidence line as a reader of the page sees it: the type and the date, the
    reference as a link, then the note after a period where the entry has one."""
    reference = entry["reference"]
    line = f"- Evidence: {entry['type']} dated {entry['date']}, [{reference}]({reference})"
    return f"{line}. {entry['note']}" if entry.get("note") else line


def references(text: str) -> list[str]:
    """The lines of a page's References section, blank lines left out."""
    return [line for line in REFERENCES_SECTION_RE.search(text).group(1).split("\n") if line]


def edit_technique(root: Path, tid: str, change) -> None:
    """Apply change to technique tid in the matrix.json under root and write it back."""
    path = root / "matrix.json"
    matrix = json.loads(path.read_text(encoding="utf-8"))
    change(next(t for t in matrix["techniques"] if t["id"] == tid))
    path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")


def hold_t2001_entries(root: Path) -> None:
    """Give T-2001 in the tree at root T2001_ENTRIES as its evidence and have --fix write their
    Evidence lines on its page, which then show T2001_LAB and T2001_EVIDENCE."""
    edit_technique(root, "T-2001", lambda t: t.update(evidence=[dict(e) for e in T2001_ENTRIES]))
    fixed = run_checker(root, "--fix")
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr


def test_t2001_references_cite_the_dvaa_challenge_and_the_endpoint_its_entries_were_read_from(source):
    # The sync writes T-2001 a telemetry entry dated with its read when the period it writes
    # serves T-2001 samples, and none when it serves none.
    matrix = json.loads((source / "matrix.json").read_text(encoding="utf-8"))
    t2001 = next(t for t in matrix["techniques"] if t["id"] == "T-2001")
    telemetry = [e for e in t2001["evidence"] if e["type"] == "honeypot-telemetry"]
    assert [(e["reference"], e["date"]) for e in telemetry] in (
        [], [(ENDPOINT, matrix["wildPrevalenceSource"]["read"])])
    text = (source / "techniques" / "T-2001.md").read_text(encoding="utf-8")
    assert references(text) == T2001_LINKS + [T2001_LAB] + [evidence_line(e) for e in telemetry]


@pytest.mark.parametrize("technique", TECHNIQUES, ids=[t["id"] for t in TECHNIQUES])
def test_references_list_each_evidence_entry_under_the_tactic_link(technique):
    text = (ROOT / "techniques" / f"{technique['id']}.md").read_text(encoding="utf-8")
    entries = technique.get("evidence") or []
    tactic = f"- Tactic: [{technique['tactic']}](../tactics/{technique['tactic']}.md)"
    assert references(text)[1:] == [tactic] + [evidence_line(entry) for entry in entries]
    assert len(EVIDENCE_LINE_RE.findall(text)) == len(entries)


def test_every_evidence_entry_in_matrix_json_has_its_line_on_a_page():
    entries = [entry for t in TECHNIQUES for entry in t.get("evidence") or []]
    lines = [line for page in sorted((ROOT / "techniques").glob("*.md"))
             for line in EVIDENCE_LINE_RE.findall(page.read_text(encoding="utf-8"))]
    assert entries
    assert len(lines) == len(entries)


def test_the_checker_renders_an_entry_as_the_page_shows_it():
    assert CHK.evidence_line(ADDED_ENTRY) == evidence_line(ADDED_ENTRY) == (
        "- Evidence: publication dated 2026-10-20, [https://example.org/post](https://example.org/post)")
    noted = dict(ADDED_ENTRY, note="Read in full.")
    assert CHK.evidence_line(noted) == evidence_line(ADDED_ENTRY) + ". Read in full."


def test_a_missing_evidence_line_is_red_and_fixed(tree):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, T2001_EVIDENCE + "\n", "")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert T2001_NOT_LISTED in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before
    assert run_checker(tree).returncode == 0


STALE_EVIDENCE = [
    ("date", T2001_EVIDENCE.replace("dated 2026-10-19", "dated 2026-10-18")),
    ("type", T2001_EVIDENCE.replace("honeypot-telemetry", "observation")),
    ("reference", T2001_EVIDENCE.replace(f"[{ENDPOINT}]({ENDPOINT})",
                                         "[https://example.org/post](https://example.org/post)")),
    ("no note", T2001_EVIDENCE.split(". The ")[0]),
]


@pytest.mark.parametrize("stale", [line for _, line in STALE_EVIDENCE],
                         ids=[name for name, _ in STALE_EVIDENCE])
def test_a_stale_evidence_line_is_red_and_fixed(tree, stale):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, T2001_EVIDENCE, stale)

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert T2001_NOT_LISTED in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_an_evidence_line_outside_its_place_is_red_and_moved_back(tree):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, T2001_EVIDENCE + "\n", "")
    mutate(page, "- **Evidence Tier:** observed\n",
           "- **Evidence Tier:** observed\n" + T2001_EVIDENCE + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert T2001_NOT_LISTED in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_a_repeated_evidence_line_is_red_and_fixed(tree):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, T2001_EVIDENCE + "\n", T2001_EVIDENCE + "\n" + T2001_EVIDENCE + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert T2001_NOT_LISTED in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_an_evidence_line_on_a_technique_with_no_entry_is_red_and_dropped(tree):
    # The sync writes a telemetry entry on each technique a period serves samples on, so the
    # case drops the entries of T-1001, and with --fix their lines, before it adds a line.
    edit_technique(tree, "T-1001", lambda t: t.pop("evidence", None))
    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 0, fixed.stdout + fixed.stderr
    page = tree / "techniques" / "T-1001.md"
    before = page.read_text(encoding="utf-8")
    mutate(page, T1001_TACTIC, T1001_TACTIC + T2001_EVIDENCE + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert ("T-1001: page has an Evidence line, and matrix.json carries no evidence entry for "
            "the technique") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == before


def test_evidence_lines_follow_an_entry_added_to_the_data(tree):
    hold_t2001_entries(tree)
    edit_technique(tree, "T-2001", lambda t: t["evidence"].append(ADDED_ENTRY))

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert (f"T-2001: References section does not list the evidence entries matrix.json carries "
            f"({T2001_LISTED}; publication https://example.org/post 2026-10-20), one Evidence line "
            f"each in order directly under the Tactic link") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-2001.md").read_text(encoding="utf-8")
    assert references(page) == T2001_LINKS + [T2001_LAB, T2001_EVIDENCE, evidence_line(ADDED_ENTRY)]
    assert run_checker(tree).returncode == 0


def test_evidence_lines_follow_the_entries_removed_from_the_data(tree):
    hold_t2001_entries(tree)
    edit_technique(tree, "T-2001", lambda t: t.pop("evidence"))

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert ("T-2001: page has 2 Evidence lines, and matrix.json carries no evidence entry for "
            "the technique") in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    page = (tree / "techniques" / "T-2001.md").read_text(encoding="utf-8")
    assert references(page) == T2001_LINKS
    assert run_checker(tree).returncode == 0


def test_an_evidence_line_inside_a_fenced_block_is_not_a_data_line(tree):
    page = tree / "techniques" / "T-1001.md"
    mutate(page, "## References\n", "```markdown\n" + T2001_EVIDENCE + "\n```\n\n## References\n")
    result = run_checker(tree)
    assert result.returncode == 0, result.stdout


def test_evidence_lines_with_no_tactic_link_to_go_under_are_left_alone(tree):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    mutate(page, T2001_LINKS[1] + "\n", "")
    mutate(page, T2001_EVIDENCE, T2001_EVIDENCE.replace("dated 2026-10-19", "dated 2026-10-18"))
    stale = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-2001: page has no 'References tactic' line" in result.stdout
    assert T2001_NOT_LISTED in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 1, "--fix has no Tactic link to write the lines under, so it stays red"
    assert "FAIL: could not rewrite" in fixed.stdout
    assert page.read_text(encoding="utf-8") == stale


def test_evidence_lines_with_two_tactic_links_to_go_under_are_left_alone(tree):
    hold_t2001_entries(tree)
    page = tree / "techniques" / "T-2001.md"
    mutate(page, T2001_EVIDENCE, T2001_EVIDENCE.replace("dated 2026-10-19", "dated 2026-10-18"))
    mutate(page, "- **Evidence Tier:** observed\n",
           "- **Evidence Tier:** observed\n" + T2001_LINKS[1] + "\n")
    stale = page.read_text(encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert "T-2001: page has 2 'References tactic' lines" in result.stdout
    assert T2001_NOT_LISTED in result.stdout

    assert run_checker(tree, "--fix").returncode == 1
    assert page.read_text(encoding="utf-8") == stale


# The check compared only the text of the Data Sources line, never its position. Each case
# puts the line directly after one shipped T-1001 line: the last References line, the HMA
# Checks line (so it sits directly above the OASB Controls line) and the last control the
# Mitigation section lists.
MISPLACED_AFTER = [
    ("below-references", "- Tactic: [reconnaissance](../tactics/reconnaissance.md)\n"),
    ("above-controls", "- **HMA Checks:** WEBEXPOSE-001, WEBEXPOSE-002, MCP-011\n"),
    ("in-mitigation", "- OASB 10.5: Recovery and Rollback\n"),
]
MISPLACED = "T-1001: Data Sources line is not directly under the OASB Controls line"


def with_data_sources_line(page: str, line: str) -> str:
    """The page with ``line`` directly under its OASB Controls line, where --fix writes it."""
    return page.replace(T1001_CONTROLS + "\n", T1001_CONTROLS + "\n" + line + "\n")


@pytest.mark.parametrize("after", [after for _, after in MISPLACED_AFTER],
                         ids=[name for name, _ in MISPLACED_AFTER])
def test_a_data_sources_line_away_from_the_oasb_controls_line_is_red_and_moved(tree, after):
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE])
    page = tree / "techniques" / "T-1001.md"
    shipped = page.read_text(encoding="utf-8")
    mutate(page, after, after + EXAMPLE_LINE + "\n")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert MISPLACED in result.stdout

    fixed = run_checker(tree, "--fix")
    assert fixed.returncode == 0, fixed.stdout
    assert page.read_text(encoding="utf-8") == with_data_sources_line(shipped, EXAMPLE_LINE)
    assert run_checker(tree).returncode == 0


def test_a_stale_data_sources_line_away_from_the_oasb_controls_line_is_rewritten_under_it(tree):
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE])
    page = tree / "techniques" / "T-1001.md"
    shipped = page.read_text(encoding="utf-8")
    by_id = EXAMPLE_LINE.replace("Example request log", "example-log")
    page.write_text(shipped + by_id + "\n", encoding="utf-8")

    result = run_checker(tree)
    assert result.returncode == 1, result.stdout
    assert f"T-1001: Data Sources line is '{by_id}', matrix.json says '{EXAMPLE_LINE}'" in result.stdout
    assert MISPLACED in result.stdout

    assert run_checker(tree, "--fix").returncode == 0
    assert page.read_text(encoding="utf-8") == with_data_sources_line(shipped, EXAMPLE_LINE)


@pytest.mark.parametrize("controls,failure", [
    ("", "T-1001: page has no 'OASB Controls' line"),
    (T1001_CONTROLS + "\n" + T1001_CONTROLS + "\n", "T-1001: page has 2 'OASB Controls' lines"),
], ids=["no-controls-line", "two-controls-lines"])
def test_a_data_sources_line_stays_put_on_a_page_without_one_oasb_controls_line(tree, controls,
                                                                                 failure):
    # Only the text of the line is checked there, so a stale one is rewritten where it is.
    map_data_sources(tree, EXAMPLE_MAPPINGS, [EXAMPLE_SOURCE])
    page = tree / "techniques" / "T-1001.md"
    mutate(page, T1001_CONTROLS + "\n", controls)
    before = page.read_text(encoding="utf-8")
    by_id = EXAMPLE_LINE.replace("Example request log", "example-log")
    page.write_text(before + by_id + "\n", encoding="utf-8")

    result = run_checker(tree, "--fix")
    assert result.returncode == 1, result.stdout
    assert failure in result.stdout
    assert f"T-1001: Data Sources line is '{by_id}', matrix.json says '{EXAMPLE_LINE}'" in result.stdout
    assert MISPLACED not in result.stdout, "with no single OASB Controls line there is no place to move it to"
    assert page.read_text(encoding="utf-8") == before + EXAMPLE_LINE + "\n"


# --------------------------------------------------------------------------- trees the sync wrote
# scripts/sync_wild_prevalence.py writes on each technique the samples a period serves, with
# a honeypot-telemetry entry dated with its read on each technique served samples and none on
# the others, and the technique pages list the entries matrix.json then carries.


def days_ago(days: int) -> str:
    return (date.today() - timedelta(days=days)).isoformat()


# The techniques a period serves samples on, from the technique ids of the tree.
SAMPLED = [
    pytest.param(lambda ids: ["T-1001"], id="samples on T-1001 alone"),
    pytest.param(lambda ids: ids, id="samples on every technique"),
    pytest.param(lambda ids: [], id="samples on no technique"),
]


@pytest.fixture(scope="module", params=SAMPLED)
def synced(request, tmp_path_factory) -> Path:
    """A copy of the repository on which the sync wrote the period from 31 to 2 days before
    the run, read the day before, with samples on the techniques the param names and on no
    other. The copy first gives no period, as the sync writes no values for a period that does
    not start after the one matrix.json holds."""
    root = tmp_path_factory.mktemp("synced") / "tree"
    shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules", ".DS_Store"))
    path = root / "matrix.json"
    matrix = json.loads(path.read_text(encoding="utf-8"))
    matrix["wildPrevalenceSource"].pop("period", None)
    path.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    ids = [t["id"] for t in matrix["techniques"]]
    sampled = request.param(ids)
    response = root.parent / "response.json"
    response.write_text(json.dumps({
        "wildPeriod": {"start": days_ago(31), "end": days_ago(2)},
        "techniques": [{"id": tid, "wildPrevalence": 50 if tid in sampled else 0,
                        "wildSampleCount": 12 if tid in sampled else 0} for tid in ids]}),
        encoding="utf-8")
    proc = subprocess.run([sys.executable, str(root / "scripts" / "sync_wild_prevalence.py"),
                           "--payload", str(response), "--read-date", days_ago(1)],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    written = json.loads(path.read_text(encoding="utf-8"))["techniques"]
    assert [t["id"] for t in written
            if any(e["type"] == "honeypot-telemetry" for e in t.get("evidence", []))] == sampled
    return root


# The cases of the Evidence lines: each reads or changes the Evidence lines of T-2001 or of
# T-1001.
EVIDENCE_CASES = [
    pytest.param(test_t2001_references_cite_the_dvaa_challenge_and_the_endpoint_its_entries_were_read_from,
                 id="the T-2001 References lines"),
    pytest.param(test_a_missing_evidence_line_is_red_and_fixed, id="a missing line"),
    *[pytest.param(functools.partial(test_a_stale_evidence_line_is_red_and_fixed, stale=line),
                   id=f"a stale line: {name}") for name, line in STALE_EVIDENCE],
    pytest.param(test_an_evidence_line_outside_its_place_is_red_and_moved_back, id="a line outside its place"),
    pytest.param(test_a_repeated_evidence_line_is_red_and_fixed, id="a repeated line"),
    pytest.param(test_an_evidence_line_on_a_technique_with_no_entry_is_red_and_dropped,
                 id="a line on a technique with no entry"),
    pytest.param(test_evidence_lines_follow_an_entry_added_to_the_data, id="an entry added"),
    pytest.param(test_evidence_lines_follow_the_entries_removed_from_the_data, id="the entries removed"),
    pytest.param(test_an_evidence_line_inside_a_fenced_block_is_not_a_data_line, id="a line in a fence"),
    pytest.param(test_evidence_lines_with_no_tactic_link_to_go_under_are_left_alone, id="no Tactic link"),
    pytest.param(test_evidence_lines_with_two_tactic_links_to_go_under_are_left_alone, id="two Tactic links"),
]


@pytest.mark.parametrize("case", EVIDENCE_CASES)
def test_an_evidence_line_case_passes_on_a_tree_the_sync_wrote_samples_into(synced, case, tmp_path):
    # Each case runs on a scratch copy of the tree the sync wrote; the T-2001 References case
    # reads that copy as it reads the committed tree.
    case(scratch_tree(synced, tmp_path))
