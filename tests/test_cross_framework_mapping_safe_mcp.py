"""docs/cross-framework-mapping.md and its README entry name the SAFE-MCP crosswalk.

The mapping page tells a reader which outside catalogues the matrix is mapped to, and the
README's Documentation entry says what the page covers. The part of the page on SAFE-MCP is
every line that names it: its table row and its paragraph, which is one line. This test fails
when no line names SAFE-MCP, when that part has no relative link to a file under crosswalks/,
when a relative link in it leads to no file in the repository, and when the "Documentation"
section of README.md does not have exactly one line that links the page, or has one that does
not name SAFE-MCP. tests/test_crosswalks.py holds what the crosswalk says.
"""

import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "SAFE-MCP"
PAGE = "docs/cross-framework-mapping.md"
CROSSWALKS = "crosswalks/"

LINK_RE = re.compile(r"\]\(([^)\s]+)(?:[ \t]+[^)\n]*)?\)")
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
SECTION_RE = re.compile(r"^## Documentation[ \t]*\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)


def relative_links(line):
    """The paths from the root of the relative links in a line of the page."""
    paths = (target.partition("#")[0] for target in LINK_RE.findall(line)
             if not URL_RE.match(target))
    return [posixpath.normpath(posixpath.join(posixpath.dirname(PAGE), path))
            for path in paths if path]


def page_problems(text, root):
    """What is wrong with how a text of the page speaks of SAFE-MCP, for a repository at `root`."""
    lines = [line for line in text.splitlines() if NAME in line]
    if not lines:
        return [f"{PAGE}: does not name {NAME}"]
    links = [path for line in lines for path in relative_links(line)]
    found = [f"{PAGE}: links {path}, which is not a file in the repository"
             for path in links if path.startswith("../") or not (root / path).is_file()]
    if not any(path.startswith(CROSSWALKS) for path in links):
        found.append(f"{PAGE}: names {NAME} and links no file under {CROSSWALKS}")
    return found


def readme_problems(text):
    """What is wrong with the Documentation entry for the page in a README text."""
    m = SECTION_RE.search(text)
    lines = [line for line in m.group(1).splitlines() if f"]({PAGE})" in line] if m else []
    if len(lines) != 1:
        return [f"README.md: {len(lines)} lines under 'Documentation' link {PAGE}, not 1"]
    return [] if NAME in lines[0] else [f"README.md: the entry for {PAGE} does not name {NAME}"]


def test_the_page_names_safe_mcp_and_its_links_there_resolve():
    assert page_problems((ROOT / PAGE).read_text(encoding="utf-8"), ROOT) == []


def test_the_readme_entry_for_the_page_names_safe_mcp():
    assert readme_problems((ROOT / "README.md").read_text(encoding="utf-8")) == []


def test_a_page_without_the_name_or_a_crosswalk_link_is_refused(tmp_path):
    for name in ("crosswalks/residue.md", "matrix.json"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("", encoding="utf-8")
    link = "[residue](../crosswalks/residue.md#part)"
    assert page_problems(f"{NAME}: [data](../matrix.json), {link}\n", tmp_path) == []
    assert page_problems(f"MITRE ATLAS: {link}\n", tmp_path) == [f"{PAGE}: does not name {NAME}"]
    # A link on a line that does not name SAFE-MCP and a URL are not links to the crosswalk.
    for text in (f"{NAME}: [data](../matrix.json)\n\n{link}\n",
                 f"[{NAME}](https://example.invalid/crosswalks/residue.md)\n"):
        assert page_problems(text, tmp_path) == [
            f"{PAGE}: names {NAME} and links no file under {CROSSWALKS}"], text


def test_a_link_that_leads_to_no_file_in_the_repository_is_reported(tmp_path):
    root = tmp_path / "repository"
    (root / "crosswalks").mkdir(parents=True)
    (root / "crosswalks" / "residue.md").write_text("", encoding="utf-8")
    (tmp_path / "outside.md").write_text("", encoding="utf-8")
    link = "[residue](../crosswalks/residue.md)"
    for target, path in (("../crosswalks/gone.md", "crosswalks/gone.md"),
                         ("crosswalks/residue.md", "docs/crosswalks/residue.md"),
                         ("../crosswalks/", "crosswalks"),
                         ("../../outside.md", "../outside.md")):
        assert page_problems(f"{NAME}: {link}, [other]({target})\n", root) == [
            f"{PAGE}: links {path}, which is not a file in the repository"], target


def test_a_readme_without_one_entry_that_names_safe_mcp_is_refused():
    entry = f"- [Cross-framework mapping]({PAGE}): what OASB provides"
    named = f"{entry}, and {NAME}"
    head, tail = "# Title\n\n## Documentation\n\n", "\n\n## License\n\nText\n"
    assert readme_problems(head + named + tail) == []
    # The name on another line of the section is not in the entry.
    assert readme_problems(f"{head}{entry}\n- {NAME}{tail}") == [
        f"README.md: the entry for {PAGE} does not name {NAME}"]
    for text, count in ((f"{named}\n", 0), (f"{head}Text{tail}{named}\n", 0),
                        (f"{head}{named}\n{named}{tail}", 2)):
        assert readme_problems(text) == [
            f"README.md: {count} lines under 'Documentation' link {PAGE}, not 1"], text
