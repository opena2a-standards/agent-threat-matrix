"""README.md's Documentation entry for docs/overview.md names the catalogues the page names.

The entry tells a reader which catalogues the Overview compares the matrix with. This test
reads the line of the "Documentation" section that links docs/overview.md, and fails when that
line does not name each of the four catalogues in CATALOGUES, or when it names one that the
Overview itself does not name, so that the entry cannot promise what the page lacks. It also
fails when the section has no such line, or more than one.
tests/test_overview_catalogues.py holds that the Overview links the crosswalk to SAFE-MCP.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
OVERVIEW = "docs/overview.md"
CATALOGUES = ("MITRE ATLAS", "OWASP Top 10 for LLM", "MITRE ATT&CK", "SAFE-MCP")

SECTION_RE = re.compile(r"^## Documentation[ \t]*\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)


def entries(readme):
    """The lines of a README text's Documentation section that link the Overview."""
    m = SECTION_RE.search(readme)
    return [line for line in m.group(1).splitlines() if f"]({OVERVIEW})" in line] if m else []


def problems(readme, overview):
    """Return what is wrong with the entry in a README text, for the text of an Overview."""
    lines = entries(readme)
    if len(lines) != 1:
        return [f"README.md: {len(lines)} lines under 'Documentation' link {OVERVIEW}, not 1"]
    found = [f"README.md: the entry for {OVERVIEW} does not name {name}"
             for name in CATALOGUES if name not in lines[0]]
    found += [f"README.md: the entry for {OVERVIEW} names {name}, which the page does not name"
              for name in CATALOGUES if name in lines[0] and name not in overview]
    return found


def readme_with(*lines):
    """A README text whose Documentation section holds `lines`."""
    return "# Title\n\n## Documentation\n\n" + "\n".join(lines) + "\n\n## License\n\nText\n"


ENTRY = f"- [Overview]({OVERVIEW}): what it leaves to " + ", ".join(CATALOGUES)
PAGE = "# Overview\n\n" + "".join(f"- see {name}\n" for name in CATALOGUES)


def test_the_entry_names_the_catalogues_the_overview_names():
    assert problems(README.read_text(encoding="utf-8"),
                    (ROOT / OVERVIEW).read_text(encoding="utf-8")) == []


def test_a_catalogue_the_entry_leaves_out_is_reported_by_name():
    assert problems(readme_with(ENTRY), PAGE) == []
    for name in CATALOGUES:
        # The name on another line of the section is not in the entry.
        readme = readme_with(ENTRY.replace(name, "another"), f"- {name}")
        assert problems(readme, PAGE) == [
            f"README.md: the entry for {OVERVIEW} does not name {name}"], name


def test_a_catalogue_the_overview_lacks_is_reported_by_name():
    for name in CATALOGUES:
        assert problems(readme_with(ENTRY), PAGE.replace(name, "another")) == [
            f"README.md: the entry for {OVERVIEW} names {name}, which the page does not name"], name


def test_a_section_without_exactly_one_entry_is_refused():
    outside = f"# Title\n\n{ENTRY}\n\n## Documentation\n\nText\n\n## License\n\n{ENTRY}\n"
    for readme, count in ((outside, 0), (f"{ENTRY}\n", 0), (readme_with(ENTRY, ENTRY), 2)):
        assert problems(readme, PAGE) == [
            f"README.md: {count} lines under 'Documentation' link {OVERVIEW}, not 1"], readme
