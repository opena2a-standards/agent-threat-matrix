"""README.md's "Documentation" section links to docs/scripts.md.

The section is the list a reader uses to find the pages under docs/. A reader who looks there
for what a script does finds the guide only if the list has an entry for it. This test reads
the text between the "## Documentation" heading and the next "## " heading, and fails when
that text holds no Markdown link whose target is docs/scripts.md, or when the repository
holds no docs/scripts.md. A link in a code span or in a fenced block is not a link.
tests/test_scripts_guide.py holds what the guide says, and that the README links to it
somewhere; this test holds where.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
GUIDE = "docs/scripts.md"

SECTION_RE = re.compile(r"^## Documentation[ \t]*\n(.*?)(?=^## |\Z)", re.MULTILINE | re.DOTALL)
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
# An inline link to the guide: the path bare, after ./ or in angle brackets, with an optional
# fragment and an optional title.
LINK_RE = re.compile(
    r"\]\(\s*<?(?:\./)?" + re.escape(GUIDE) + r"(?:#[^)\s>]*)?>?(?:\s+[^)\n]*)?\)")


def prose(text):
    """A Markdown text without its fenced code blocks, with each code span replaced by a space."""
    lines, fence = [], None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
        elif m:
            fence = m.group(1)
        else:
            lines.append(CODE_SPAN_RE.sub(" ", line))
    return "\n".join(lines)


def problems(readme, root):
    """Return what is wrong with the pointer in a README text, for a repository at `root`."""
    found = []
    m = SECTION_RE.search(readme)
    if m is None:
        found.append("README.md: no '## Documentation' heading")
    elif not LINK_RE.search(prose(m.group(1))):
        found.append(f"README.md: 'Documentation' does not link to {GUIDE}")
    if not (root / GUIDE).is_file():
        found.append(f"{GUIDE}: not in the repository")
    return found


def test_documentation_links_to_the_scripts_guide():
    assert problems(README.read_text(encoding="utf-8"), ROOT) == []


def test_each_form_of_the_link_passes():
    for target in (GUIDE, f"./{GUIDE}", f"<{GUIDE}>", f"{GUIDE}#layout", f'{GUIDE} "Scripts"'):
        readme = f"## Documentation\n\n- [Scripts]({target}): what each script does\n"
        assert problems(readme, ROOT) == [], target


def test_a_link_outside_the_section_does_not_count():
    link = f"[Scripts]({GUIDE})"
    readme = f"{link}\n\n## Documentation\n\n- [Schema](docs/schema.md)\n\n## License\n\n{link}\n"
    assert problems(readme, ROOT) == [f"README.md: 'Documentation' does not link to {GUIDE}"]


def test_a_name_without_a_link_is_refused():
    for entry in (GUIDE, f"`{GUIDE}`", f"`[Scripts]({GUIDE})`",
                  f"the guide:\n\n```\n[Scripts]({GUIDE})\n```",
                  "[Scripts](docs/schema.md)", f"[Scripts](https://example.invalid/{GUIDE})",
                  f"[Scripts]({GUIDE}.txt)", "[Scripts](scripts.md)"):
        readme = f"## Documentation\n\n- {entry}\n\n## License\n"
        assert problems(readme, ROOT) == [
            f"README.md: 'Documentation' does not link to {GUIDE}"], entry


def test_a_missing_heading_is_refused():
    readme = f"# Title\n\n### Documentation\n\n[Scripts]({GUIDE})\n"
    assert problems(readme, ROOT) == ["README.md: no '## Documentation' heading"]


def test_a_missing_file_is_refused(tmp_path):
    readme = f"## Documentation\n\n- [Scripts]({GUIDE})\n"
    assert problems(readme, tmp_path) == [f"{GUIDE}: not in the repository"]
