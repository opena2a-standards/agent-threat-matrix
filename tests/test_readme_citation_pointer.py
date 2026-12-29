"""README.md's "How to Cite" section points to CITATION.cff.

The section gives the citations as text to copy. A researcher who reads only that section
learns that a reference manager can read the framework's citation from a file only if the
section says so. This test reads the text between the "## How to Cite" heading and the next
"## " heading, and fails when that text does not name CITATION.cff or does not link to it
with a relative link, or when the repository's root holds no CITATION.cff.
tests/test_citation.py holds what the file says.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
NAME = "CITATION.cff"

SECTION_RE = re.compile(r"^## How to Cite[ \t]*\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)


def problems(readme, root):
    """Return what is wrong with the pointer in a README text, for a repository at `root`."""
    found = []
    m = SECTION_RE.search(readme)
    if m is None:
        found.append("README.md: no '## How to Cite' heading")
    elif NAME not in m.group(1):
        found.append(f"README.md: 'How to Cite' does not name {NAME}")
    elif f"]({NAME})" not in m.group(1):
        found.append(f"README.md: 'How to Cite' names {NAME} and does not link to it")
    if not (root / NAME).is_file():
        found.append(f"{NAME}: not at the repository's root")
    return found


def test_how_to_cite_points_to_the_citation_file():
    assert problems(README.read_text(encoding="utf-8"), ROOT) == []


def test_a_pointer_outside_the_section_does_not_count():
    readme = f"## How to Cite\n\n> text\n\n## Documentation\n\n[`{NAME}`]({NAME})\n"
    assert problems(readme, ROOT) == [f"README.md: 'How to Cite' does not name {NAME}"]


def test_a_name_without_a_link_is_refused():
    readme = f"## How to Cite\n\nSee {NAME}.\n"
    assert problems(readme, ROOT) == [
        f"README.md: 'How to Cite' names {NAME} and does not link to it"]


def test_a_missing_heading_is_refused():
    assert problems("# Title\n", ROOT) == ["README.md: no '## How to Cite' heading"]


def test_a_missing_file_is_refused(tmp_path):
    readme = f"## How to Cite\n\n[`{NAME}`]({NAME})\n"
    assert problems(readme, tmp_path) == [f"{NAME}: not at the repository's root"]
