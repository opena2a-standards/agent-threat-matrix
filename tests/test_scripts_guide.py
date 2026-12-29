"""docs/scripts.md has an entry for every script, and README.md links to it.

docs/scripts.md says what each Python file directly under scripts/ does, how to run it, which
files it writes and whether it needs the network. These tests list scripts/*.py when they run,
so a script added without an entry fails them. They hold three properties, each on the shipped
pages and then on a copy in which the property is broken:

- each script has an entry: a level-three heading that is the file name in a code span, over a
  section that gives the command, ``python3 scripts/<name>``;
- each file the guide names, in such a heading or as a path under scripts/, exists;
- README.md has a Markdown link, outside code, whose target is docs/scripts.md.

Only files of the repository are read.
"""

import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "docs/scripts.md"
README = "README.md"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^ {0,3}#{1,3}\s")
ENTRY_RE = re.compile(r"^### `([^`/]+\.py)`\s*$")
# A path under scripts/, ending in a letter or digit so a full stop after it is not read.
PATH_RE = re.compile(r"(?<![\w.-])scripts/([\w./-]*\w)")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
LINK_RE = re.compile(r"\]\(<?(?:\./)?docs/scripts\.md(?:#[^)\s>]*)?>?\)")


def unfenced(text: str) -> list:
    """The lines of a Markdown text that are outside fenced code blocks."""
    lines, fence = [], None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
        elif m:
            fence = m.group(1)
        else:
            lines.append(line)
    return lines


def script_names(root: Path) -> list:
    return sorted(p.name for p in (root / "scripts").glob("*.py"))


def entries(text: str) -> dict:
    """The body of each entry of the guide, by the file name its heading gives."""
    found, name = {}, None
    for line in unfenced(text):
        if HEADING_RE.match(line):
            m = ENTRY_RE.match(line)
            name = m.group(1) if m else None
            if name:
                found[name] = ""
        elif name:
            found[name] += line + "\n"
    return found


def guide_problems(root: Path) -> list:
    """One line for each way the tree at `root` breaks a property this module holds."""
    guide = root / GUIDE
    if not guide.is_file():
        return [f"{GUIDE} is missing"]
    text = guide.read_text(encoding="utf-8")
    described = entries(text)
    problems = []
    for name in script_names(root):
        if name not in described:
            problems.append(f"{GUIDE} has no entry for scripts/{name}")
        elif not re.search(rf"python3 scripts/{re.escape(name)}(?![\w.-])", described[name]):
            problems.append(f"{GUIDE}: the entry for scripts/{name} does not give its command")
    for name in sorted(set(described) | set(PATH_RE.findall(text))):
        if not (root / "scripts" / name).is_file():
            problems.append(f"{GUIDE} names scripts/{name}, which does not exist")
    readme = "\n".join(CODE_SPAN_RE.sub(" ", line)
                       for line in unfenced((root / README).read_text(encoding="utf-8")))
    if not LINK_RE.search(readme):
        problems.append(f"{README} does not link to {GUIDE}")
    return problems


@pytest.fixture
def tree(tmp_path):
    """A scratch tree holding the scripts, the guide and the README."""
    root = tmp_path / "tree"
    (root / "docs").mkdir(parents=True)
    shutil.copytree(ROOT / "scripts", root / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    for rel in (GUIDE, README):
        shutil.copyfile(ROOT / rel, root / rel)
    return root


def rewrite(page: Path, old: str, new: str) -> None:
    text = page.read_text(encoding="utf-8")
    assert old in text, f"{page.name} no longer holds {old!r}; this test needs another anchor"
    page.write_text(text.replace(old, new), encoding="utf-8")


def test_the_scripts_are_found():
    assert script_names(ROOT), "no scripts/*.py found, so the tests below would hold nothing"


def test_the_shipped_guide_is_complete():
    assert guide_problems(ROOT) == []


def test_the_scratch_copy_is_sound(tree):
    assert guide_problems(tree) == []


def test_a_missing_guide_is_reported(tree):
    (tree / GUIDE).unlink()
    assert guide_problems(tree) == [f"{GUIDE} is missing"]


def test_a_new_script_without_an_entry_is_reported(tree):
    (tree / "scripts" / "new_script.py").write_text("", encoding="utf-8")
    assert guide_problems(tree) == [f"{GUIDE} has no entry for scripts/new_script.py"]


def test_a_mention_outside_an_entry_is_not_an_entry(tree):
    (tree / "scripts" / "new_script.py").write_text("", encoding="utf-8")
    with (tree / GUIDE).open("a", encoding="utf-8") as fh:
        fh.write("\nSee `python3 scripts/new_script.py`.\n\n```\n### `new_script.py`\n```\n")
    assert guide_problems(tree) == [f"{GUIDE} has no entry for scripts/new_script.py"]


def test_an_entry_without_its_command_is_reported(tree):
    (tree / "scripts" / "new_script.py").write_text("", encoding="utf-8")
    with (tree / GUIDE).open("a", encoding="utf-8") as fh:
        fh.write("\n### `new_script.py`\n\nDoes something.\n")
    assert guide_problems(tree) == [
        f"{GUIDE}: the entry for scripts/new_script.py does not give its command"]


def test_a_removed_script_is_reported(tree):
    name = script_names(tree)[0]
    (tree / "scripts" / name).unlink()
    assert guide_problems(tree) == [f"{GUIDE} names scripts/{name}, which does not exist"]


@pytest.mark.parametrize("mention", [
    "Run `python3 scripts/gone.py --check`.",
    "See [the script](../scripts/gone.py).",
    "It is in scripts/gone.py.",
    "```bash\npython3 scripts/gone.py\n```",
    "### `gone.py`",
])
def test_a_named_file_that_does_not_exist_is_reported(tree, mention):
    with (tree / GUIDE).open("a", encoding="utf-8") as fh:
        fh.write(f"\n{mention}\n")
    assert guide_problems(tree) == [f"{GUIDE} names scripts/gone.py, which does not exist"]


@pytest.mark.parametrize("replacement", [
    "docs/scripts.md",
    "`[Scripts](docs/scripts.md)`",
    "[Scripts](docs/schema.md)",
    "[Scripts](https://example.invalid/docs/scripts.md)",
])
def test_a_readme_without_the_link_is_reported(tree, replacement):
    rewrite(tree / README, "[Scripts](docs/scripts.md)", replacement)
    assert guide_problems(tree) == [f"{README} does not link to {GUIDE}"]
