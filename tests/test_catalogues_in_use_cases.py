"""docs/use-cases.md names the four outside catalogues where it says how the matrix relates to them.

The README sends compliance readers and standards reviewers to this page to learn how the
matrix relates to the catalogues that already exist. The page answers in two places, each one
line of its source: the standards reviewer's row of the reader table, and the paragraph that
starts "What the matrix does:" in the auditor's use case. This test fails when either place is
gone or does not name one of MITRE ATT&CK, MITRE ATLAS, the OWASP Top 10 for LLM and SAFE-MCP,
when it has no relative link to a file under crosswalks/, where the SAFE-MCP crosswalk is
described, and when a link there leads to no file in the repository.
tests/test_crosswalks.py holds what the crosswalk says.
"""

import posixpath
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "docs/use-cases.md"
CROSSWALKS = "crosswalks/"
CATALOGUES = ("MITRE ATT&CK", "MITRE ATLAS", "OWASP Top 10 for LLM", "SAFE-MCP")

# The heading of the section each place stands in, and how its line starts.
PLACES = {
    "the standards reviewer's row": ("## Who reads this", "| Standards reviewer"),
    "the auditor's use case": (
        "## An auditor asks which control answers an attack", "What the matrix does:"),
}

LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def place_lines(text, heading, start):
    """The lines under `heading`, up to the next such heading, that start with `start`."""
    section, found = None, []
    for line in text.splitlines():
        if line.startswith("## "):
            section = line.rstrip()
        elif section == heading and line.startswith(start):
            found.append(line)
    return found


def crosswalk_links(line):
    """The paths from the root of the links under crosswalks/ in a line of the page."""
    paths = (target.partition("#")[0] for target in LINK_RE.findall(line) if "://" not in target)
    resolved = (posixpath.normpath(posixpath.join(posixpath.dirname(PAGE), path))
                for path in paths if path)
    return [path for path in resolved if path.startswith(CROSSWALKS)]


def problems(text, place, root):
    """What is wrong with one place of a text of the page, for a repository at `root`."""
    lines = place_lines(text, *PLACES[place])
    if len(lines) != 1:
        return [f"{PAGE}: {len(lines)} lines are {place}, not 1"]
    found = [f"{PAGE}: {place} does not name {name}"
             for name in CATALOGUES if name not in lines[0]]
    links = crosswalk_links(lines[0])
    if not links:
        found.append(f"{PAGE}: {place} links no file under {CROSSWALKS}")
    return found + [f"{PAGE}: {place} links {path}, which is not a file"
                    for path in links if not (root / path).is_file()]


@pytest.mark.parametrize("place", PLACES)
def test_the_page_names_the_four_catalogues_and_its_crosswalk_link_resolves(place):
    assert problems((ROOT / PAGE).read_text(encoding="utf-8"), place, ROOT) == []


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("name", CATALOGUES)
def test_a_page_that_stops_naming_a_catalogue_is_refused(place, name):
    text = (ROOT / PAGE).read_text(encoding="utf-8")
    (line,) = place_lines(text, *PLACES[place])
    # The name elsewhere on the page does not stand in for the one taken out of the place.
    changed = text.replace(line, line.replace(name, "another catalogue")) + f"\n{name}\n"
    assert problems(changed, place, ROOT) == [f"{PAGE}: {place} does not name {name}"]


@pytest.mark.parametrize("place", PLACES)
def test_a_page_without_a_crosswalk_link_that_resolves_is_refused(place, tmp_path):
    (tmp_path / "crosswalks").mkdir()
    (tmp_path / "crosswalks" / "README.md").write_text("", encoding="utf-8")
    heading, start = PLACES[place]

    def page(target):
        return f"{heading}\n\n{start} {', '.join(CATALOGUES)} [crosswalks]({target})\n"

    assert problems(page("../crosswalks/README.md#data-files"), place, tmp_path) == []
    assert problems(page("../crosswalks/gone.md"), place, tmp_path) == [
        f"{PAGE}: {place} links crosswalks/gone.md, which is not a file"]
    for target in ("https://example.invalid/crosswalks/README.md", "crosswalks/README.md"):
        assert problems(page(target), place, tmp_path) == [
            f"{PAGE}: {place} links no file under {CROSSWALKS}"], target


@pytest.mark.parametrize("place", PLACES)
def test_a_page_without_the_place_is_refused(place):
    heading, start = PLACES[place]
    for text in (f"{heading}\n\nText\n", f"## Another section\n\n{start}\n"):
        assert problems(text, place, ROOT) == [f"{PAGE}: 0 lines are {place}, not 1"], text
