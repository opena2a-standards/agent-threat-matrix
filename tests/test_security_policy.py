"""Security policy tests.

SECURITY.md at the root of the repository says what counts as a security report, where a
private report goes and what the reporter can expect next. These tests hold four properties
of it, each on the shipped page and then on a copy in which the property is broken:

- the page exists;
- it has a section on how to report: a heading that says "how to report", "where to report"
  or "reporting", whose body names a destination with a link or an address;
- every relative link on it names a path that exists inside the repository, and a heading
  fragment on a link to a Markdown page names a heading of that page;
- an email address written on it is one that GOVERNANCE.md, CONTRIBUTING.md or a page under
  docs/cna/ already names, and is not on a domain reserved for examples. The policy reuses
  the channel those pages name and invents none.

The page also passes scripts/check_docs_prose.py, and the pages it reuses a channel from are
linked on it.
"""

import importlib.util
import re
import shutil
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "SECURITY.md"
PROSE_CHECKER = ROOT / "scripts" / "check_docs_prose.py"
# The pages a reporting channel may be taken from: these two and every page under docs/cna/.
SOURCE_PAGES = ("GOVERNANCE.md", "CONTRIBUTING.md")
SOURCE_DIR = "docs/cna"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
REPORT_HEADING_RE = re.compile(r"\b(?:how|where) to report\b|\breporting\b", re.I)
# An inline link or image, with its destination bare or in angle brackets and an optional
# title, and a reference definition on a line of its own.
INLINE_LINK_RE = re.compile(r"\]\(\s*(?:<([^>\n]*)>|([^)\s]*))(?:\s+[^)\n]*)?\)")
REFERENCE_RE = re.compile(r"^ {0,3}\[[^\]\n]+\]:\s*(?:<([^>\n]*)>|(\S+))")
SCHEME_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//)", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
EXAMPLE_DOMAIN_RE = re.compile(
    r"(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test|localhost)$", re.I)


def prose_lines(text: str) -> list:
    """The lines of a Markdown text that are outside fenced code blocks."""
    lines = []
    fence = None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        lines.append(line)
    return lines


def link_targets(text: str) -> list:
    """The destination of each inline link and each reference definition, in order."""
    targets = []
    for line in prose_lines(text):
        m = REFERENCE_RE.match(line)
        if m:
            targets.append(m.group(1) if m.group(1) is not None else m.group(2))
        for angled, bare in INLINE_LINK_RE.findall(line):
            targets.append(angled or bare)
    return targets


def heading_slug(heading: str) -> str:
    """The fragment GitHub gives a heading: lower case, with every character other than a
    letter, a digit, a space or a hyphen removed, and spaces written as hyphens."""
    text = re.sub(r"`([^`]*)`", r"\1", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = "".join(ch for ch in text.strip().lower() if ch.isalnum() or ch in " -")
    return text.replace(" ", "-")


def heading_slugs(text: str) -> set:
    return {heading_slug(m.group(2)) for m in map(HEADING_RE.match, prose_lines(text)) if m}


def report_sections(text: str) -> list:
    """(heading, body) for each section whose heading says how or where to report. The body
    runs to the next heading of the same or a higher level."""
    sections = []
    level = 0
    for line in prose_lines(text):
        m = HEADING_RE.match(line)
        if m and level and len(m.group(1)) <= level:
            level = 0
        if m and not level and REPORT_HEADING_RE.search(m.group(2)):
            level = len(m.group(1))
            sections.append((m.group(2), []))
        elif level:
            sections[-1][1].append(line)
    return [(heading, "\n".join(body)) for heading, body in sections]


def named_addresses(root: Path) -> set:
    """The email addresses, in lower case, that the source pages name."""
    pages = [root / rel for rel in SOURCE_PAGES]
    if (root / SOURCE_DIR).is_dir():
        pages += sorted((root / SOURCE_DIR).rglob("*.md"))
    found = set()
    for page in pages:
        if page.is_file():
            found.update(a.lower() for a in EMAIL_RE.findall(page.read_text(encoding="utf-8")))
    return found


def policy_problems(root: Path) -> list:
    """One line for each way the security policy of the tree at `root` breaks a property this
    module holds. An empty list means the page is sound."""
    page = root / PAGE
    if not page.is_file():
        return [f"{PAGE} is missing"]
    text = page.read_text(encoding="utf-8")
    problems = []

    sections = report_sections(text)
    if not sections:
        problems.append(f"{PAGE} has no section on how to report")
    elif not any(link_targets(body) or EMAIL_RE.search(body) for _, body in sections):
        problems.append(f"{PAGE}: the section on how to report names no link and no address")

    top = root.resolve()
    for target in link_targets(text):
        if SCHEME_RE.match(target):
            continue
        rel, _, fragment = target.partition("#")
        rel = unquote(rel.partition("?")[0])
        dest = (page.parent / rel).resolve() if rel else page.resolve()
        if dest != top and top not in dest.parents:
            problems.append(f"{PAGE}: link {target} leaves the repository")
        elif not dest.exists():
            problems.append(f"{PAGE}: link {target} names a path that does not exist")
        elif fragment and dest.is_file() and dest.suffix == ".md":
            if unquote(fragment).lower() not in heading_slugs(dest.read_text(encoding="utf-8")):
                problems.append(f"{PAGE}: link {target} names no heading of {dest.name}")

    known = named_addresses(root)
    for address in sorted({a.lower() for a in EMAIL_RE.findall(text)}):
        if EXAMPLE_DOMAIN_RE.search(address.rpartition("@")[2]):
            problems.append(f"{PAGE}: address {address} is on a domain reserved for examples")
        elif address not in known:
            problems.append(
                f"{PAGE}: address {address} is named by none of {', '.join(SOURCE_PAGES)} "
                f"and {SOURCE_DIR}/")
    return problems


@pytest.fixture
def tree(tmp_path):
    """A scratch tree holding the shipped page and every file a relative link on it names."""
    root = tmp_path / "tree"
    root.mkdir()
    text = (ROOT / PAGE).read_text(encoding="utf-8")
    wanted = {PAGE, *SOURCE_PAGES}
    wanted.update(unquote(t.partition("#")[0]) for t in link_targets(text) if not SCHEME_RE.match(t))
    for rel in sorted(w for w in wanted if w):
        src, dst = ROOT / rel, root / rel
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
    shutil.copytree(ROOT / SOURCE_DIR, root / SOURCE_DIR, dirs_exist_ok=True)
    return root


def rewrite(root: Path, old: str, new: str) -> None:
    page = root / PAGE
    text = page.read_text(encoding="utf-8")
    assert old in text, f"{PAGE} no longer holds {old!r}; this test needs another anchor"
    page.write_text(text.replace(old, new), encoding="utf-8")


def test_the_page_exists_at_the_root():
    assert (ROOT / PAGE).is_file(), f"{PAGE} is missing at the root of the repository"


def test_the_shipped_page_is_sound():
    assert policy_problems(ROOT) == []


def test_the_scratch_copy_is_sound(tree):
    assert policy_problems(tree) == []


def test_the_page_has_a_section_on_how_to_report():
    sections = report_sections((ROOT / PAGE).read_text(encoding="utf-8"))
    assert sections, f"{PAGE} has no section on how to report"
    assert any(link_targets(body) for _, body in sections)


def test_the_page_links_the_pages_it_takes_its_channel_from():
    targets = {t.partition("#")[0] for t in link_targets((ROOT / PAGE).read_text(encoding="utf-8"))}
    for rel in SOURCE_PAGES:
        assert rel in targets, f"{PAGE} does not link {rel}"
    assert any(t.startswith(SOURCE_DIR + "/") for t in targets), f"{PAGE} links no page under {SOURCE_DIR}/"


def test_the_page_passes_the_prose_check():
    spec = importlib.util.spec_from_file_location("check_docs_prose", PROSE_CHECKER)
    prose = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prose)
    assert PAGE in prose.markdown_files(ROOT), f"the prose check does not read {PAGE}"
    assert prose.check_text(PAGE, (ROOT / PAGE).read_text(encoding="utf-8")) == []


def test_a_missing_page_is_reported(tree):
    (tree / PAGE).unlink()
    assert policy_problems(tree) == [f"{PAGE} is missing"]


def test_a_page_without_a_report_section_is_reported(tree):
    rewrite(tree, "## How to report privately", "## Private channel")
    assert policy_problems(tree) == [f"{PAGE} has no section on how to report"]


def test_a_report_section_that_names_no_destination_is_reported(tree):
    (tree / PAGE).write_text(
        "# Security policy\n\n## How to report\n\nReport it privately.\n\n"
        "## Other pages\n\nSee [GOVERNANCE.md](GOVERNANCE.md).\n", encoding="utf-8")
    assert policy_problems(tree) == [
        f"{PAGE}: the section on how to report names no link and no address"]


def test_a_report_heading_inside_a_code_fence_is_not_a_section(tree):
    (tree / PAGE).write_text(
        "# Security policy\n\n```\n## How to report\n[x](GOVERNANCE.md)\n```\n", encoding="utf-8")
    assert policy_problems(tree) == [f"{PAGE} has no section on how to report"]


@pytest.mark.parametrize("link", [
    "[the route](NO-SUCH-PAGE.md)",
    "[the route](docs/cna/no-such-page.md#provenance)",
    "[the route](<NO SUCH PAGE.md>)",
    '[the route](NO-SUCH-PAGE.md "a title")',
    "![a figure](docs/no-such-figure.png)",
    "[the route][ref]\n\n[ref]: NO-SUCH-PAGE.md",
])
def test_a_relative_link_to_a_missing_file_is_reported(tree, link):
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write(f"\nSee {link}.\n")
    problems = policy_problems(tree)
    assert len(problems) == 1, problems
    assert "names a path that does not exist" in problems[0]


def test_a_linked_file_that_is_removed_is_reported(tree):
    (tree / "CONTRIBUTING.md").unlink()
    problems = policy_problems(tree)
    assert problems, "a link to the removed CONTRIBUTING.md passed"
    assert all("CONTRIBUTING.md" in p and "does not exist" in p for p in problems), problems


def test_a_link_that_leaves_the_repository_is_reported(tree):
    (tree.parent / "outside.md").write_text("# Outside\n", encoding="utf-8")
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write("\nSee [outside](../outside.md).\n")
    assert policy_problems(tree) == [f"{PAGE}: link ../outside.md leaves the repository"]


def test_a_fragment_that_names_no_heading_is_reported(tree):
    rewrite(tree, "(GOVERNANCE.md#who-decides)", "(GOVERNANCE.md#who-decides-what)")
    problems = policy_problems(tree)
    assert problems and all("names no heading of GOVERNANCE.md" in p for p in problems), problems


def test_a_url_and_a_link_in_a_code_fence_are_not_read_as_paths(tree):
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write("\nSee [a site](https://example.invalid/NO-SUCH-PAGE.md).\n\n"
                 "```\n[x](NO-SUCH-PAGE.md)\n```\n")
    assert policy_problems(tree) == []


def test_an_address_no_source_page_names_is_reported(tree):
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write("\nWrite to security@policy-test.opena2a-standards.dev.\n")
    problems = policy_problems(tree)
    assert len(problems) == 1 and "is named by none of" in problems[0], problems


def test_an_address_a_source_page_names_passes(tree):
    with (tree / "GOVERNANCE.md").open("a", encoding="utf-8") as fh:
        fh.write("\nReach the maintainers at Reports@policy-test.opena2a-standards.dev.\n")
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write("\nWrite to reports@policy-test.opena2a-standards.dev.\n")
    assert policy_problems(tree) == []


def test_an_example_address_is_reported_though_a_source_page_names_it(tree):
    with (tree / "CONTRIBUTING.md").open("a", encoding="utf-8") as fh:
        fh.write("\nSigned-off-by: Reporter <reporter@example.com>\n")
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write("\nWrite to reporter@example.com.\n")
    problems = policy_problems(tree)
    assert len(problems) == 1 and "reserved for examples" in problems[0], problems
