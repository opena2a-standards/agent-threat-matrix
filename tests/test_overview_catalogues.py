"""docs/overview.md and the README line that links it name SAFE-MCP beside the other catalogues.

The README sends a reader to the Overview to learn how the matrix relates to the catalogues
that already exist. crosswalks/ holds a crosswalk to SAFE-MCP, which its files call by its
later name, SAF-MCP. This test fails when the Overview does not name SAFE-MCP, when the line
that names it has no relative link to a file under crosswalks/ or has one that leads to no
file, or when no README line that links docs/overview.md names SAFE-MCP.
tests/test_readme_links_docs.py holds that the README links the Overview, and
tests/test_crosswalks.py holds what the crosswalk says.
"""

import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "SAFE-MCP"
OVERVIEW = "docs/overview.md"
CROSSWALKS = "crosswalks/"

LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def crosswalk_links(line):
    """The paths from the root of the links under crosswalks/ in a line of the Overview."""
    paths = (target.partition("#")[0] for target in LINK_RE.findall(line) if "://" not in target)
    resolved = (posixpath.normpath(posixpath.join(posixpath.dirname(OVERVIEW), path))
                for path in paths if path)
    return [path for path in resolved if path.startswith(CROSSWALKS)]


def overview_problems(text, root):
    """What is wrong with how an Overview text speaks of SAFE-MCP, for a repository at `root`."""
    lines = [line for line in text.splitlines() if NAME in line]
    if not lines:
        return [f"{OVERVIEW}: does not name {NAME}"]
    links = [path for line in lines for path in crosswalk_links(line)]
    if not links:
        return [f"{OVERVIEW}: names {NAME} and links no file under {CROSSWALKS}"]
    return [f"{OVERVIEW}: links {path}, which is not a file"
            for path in links if not (root / path).is_file()]


def readme_problems(text):
    """What is wrong with the lines of a README text that link the Overview."""
    if any(f"]({OVERVIEW})" in line and NAME in line for line in text.splitlines()):
        return []
    return [f"README.md: no line that links {OVERVIEW} names {NAME}"]


def test_the_overview_names_safe_mcp_and_links_its_crosswalk():
    assert overview_problems((ROOT / OVERVIEW).read_text(encoding="utf-8"), ROOT) == []


def test_the_readme_line_that_links_the_overview_names_safe_mcp():
    assert readme_problems((ROOT / "README.md").read_text(encoding="utf-8")) == []


def test_an_overview_without_the_name_or_the_link_is_refused(tmp_path):
    page = tmp_path / "crosswalks" / "residue.md"
    page.parent.mkdir()
    page.write_text("", encoding="utf-8")
    link = "[residue](../crosswalks/residue.md#part)"
    assert overview_problems(f"- see {NAME}; {link}\n", tmp_path) == []
    assert overview_problems(f"- see MITRE ATLAS; {link}\n", tmp_path) == [
        f"{OVERVIEW}: does not name {NAME}"]
    # A link on another line, a URL and a path that leaves out ../ do not lead to the crosswalk.
    for text in (f"- see {NAME}\n- {link}\n",
                 f"- see [{NAME}](https://example.invalid/crosswalks/residue.md)\n",
                 f"- see {NAME}; [residue](crosswalks/residue.md)\n"):
        assert overview_problems(text, tmp_path) == [
            f"{OVERVIEW}: names {NAME} and links no file under {CROSSWALKS}"], text
    assert overview_problems(f"- see {NAME}; {link}, [gone](../crosswalks/gone.md)\n",
                             tmp_path) == [
        f"{OVERVIEW}: links crosswalks/gone.md, which is not a file"]


def test_a_readme_that_names_safe_mcp_on_another_line_is_refused():
    entry = f"- [Overview]({OVERVIEW}): what it leaves to MITRE ATLAS"
    assert readme_problems(f"{entry} and {NAME}\n") == []
    assert readme_problems(f"{entry}\n- {NAME}\n") == [
        f"README.md: no line that links {OVERVIEW} names {NAME}"]
