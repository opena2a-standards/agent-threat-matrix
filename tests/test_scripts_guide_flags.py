"""docs/scripts.md names every command-line flag a script accepts, under that script.

tests/test_scripts_guide.py holds that the guide has an entry for every Python file directly
under scripts/. This module holds the entries to the flags. It reads the flags a script
accepts from the script's source, without running it:

- each option string given to an ``add_argument`` call, such as ``"--check"``;
- each string written as a flag that the source compares with ``==``, ``!=``, ``in`` or
  ``not in``, as ``"--fix" in argv`` does in a script that reads its arguments itself.

A script that builds an ``argparse.ArgumentParser`` also answers ``-h`` and ``--help``, which
it does not declare: the guide may name them for such a script and need not. An
``add_argument`` call whose names are not string literals is reported, as its flags cannot be
read. A flag a script reads in any other way is not seen here, so a script that comes to do
that needs this module taught to read it.

In the guide, a flag is a word of a code span that starts with ``-`` or ``--`` and a letter.
It is read as a flag of the script whose path, ``scripts/<name>.py``, comes before it in the
same span, and otherwise of the script whose entry the span is in. In a fenced block only a
flag that follows a script's path on its line is read. The properties, each held on the
shipped pages and then on a copy in which it is broken:

- each flag a script accepts leads a list item of the script's entry: the item starts with a
  code span that starts with the flag, and goes on to say what the flag does;
- each flag the guide gives a script, in the script's entry or after its path anywhere on the
  page, is one the script accepts;
- a flag outside every entry that follows no script's path is one that some script accepts.

Only files of the repository are read.
"""

import ast
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "docs/scripts.md"

FLAG = r"--?[A-Za-z][A-Za-z0-9-]*"
FLAG_RE = re.compile(FLAG)
# A word of the guide that is a flag, with the value or the punctuation that may follow it.
WORD_RE = re.compile(rf"({FLAG})(?![\w-])")
SCRIPT_RE = re.compile(r"(?:\.{1,2}/)*scripts/([^/\s]+\.py)(?![\w-])")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^ {0,3}#{1,3}\s")
ENTRY_RE = re.compile(r"^### `([^`/]+\.py)`\s*$")
CODE_SPAN_RE = re.compile(r"(`+)(?!`)(.*?)(?<!`)\1(?!`)")
# A list item that starts with a code span that starts with a flag, and then says something.
ITEM_RE = re.compile(rf"^\s*[-*+]\s+`({FLAG})(?:[ =][^`]*)?`\s+\S")
HELP = {"-h", "--help"}


def script_names(root: Path) -> list:
    return sorted(p.name for p in (root / "scripts").glob("*.py"))


def read_flags(source: str) -> tuple:
    """The flags a script's source accepts, those it answers without declaring them, and a
    line for each ``add_argument`` call whose names cannot be read."""
    accepted, optional, unread = set(), set(), []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "attr", getattr(node.func, "id", None))
            if name == "ArgumentParser":
                off = any(k.arg == "add_help" and getattr(k.value, "value", None) is False
                          for k in node.keywords)
                optional |= set() if off else HELP
            elif name == "add_argument":
                for arg in node.args:
                    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                        unread.append(f"line {node.lineno}: an add_argument call whose names "
                                      "are not string literals")
                    elif arg.value.startswith("-"):
                        accepted.add(arg.value)
        elif isinstance(node, ast.Compare) and all(
                isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) for op in node.ops):
            for operand in [node.left, *node.comparators]:
                if isinstance(operand, ast.Constant) and isinstance(operand.value, str) \
                        and FLAG_RE.fullmatch(operand.value):
                    accepted.add(operand.value)
    return accepted, optional - accepted, unread


def flags_in(text: str, owner):
    """Each flag among the words of `text`, with the script it is read as a flag of: the one
    whose path comes before it, else `owner`."""
    for word in text.split():
        script = SCRIPT_RE.fullmatch(word.rstrip(".,;:)"))
        flag = WORD_RE.match(word)
        if script:
            owner = script.group(1)
        elif flag:
            yield flag.group(1), owner


def read_guide(text: str) -> tuple:
    """The flags that lead a list item of each entry, by script; every flag the guide gives a
    script, as (flag, script) pairs; and the flags it gives no script."""
    items, given, loose = {}, set(), set()
    entry, fence = None, None
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            else:
                given |= {(flag, owner) for flag, owner in flags_in(line, None) if owner}
            continue
        if m:
            fence = m.group(1)
            continue
        if HEADING_RE.match(line):
            m = ENTRY_RE.match(line)
            entry = m.group(1) if m else None
            if entry:
                items.setdefault(entry, set())
            continue
        m = ITEM_RE.match(line)
        if m and entry:
            items[entry].add(m.group(1))
        for span in CODE_SPAN_RE.finditer(line):
            for flag, owner in flags_in(span.group(2), entry):
                if owner:
                    given.add((flag, owner))
                else:
                    loose.add(flag)
    return items, given, loose


def flag_problems(root: Path) -> list:
    """One line for each way the tree at `root` breaks a property this module holds."""
    guide = root / GUIDE
    if not guide.is_file():
        return [f"{GUIDE} is missing"]
    items, given, loose = read_guide(guide.read_text(encoding="utf-8"))
    problems, accepted, optional = [], {}, {}
    for name in script_names(root):
        source = (root / "scripts" / name).read_text(encoding="utf-8")
        accepted[name], optional[name], unread = read_flags(source)
        problems += [f"scripts/{name}, {line}" for line in unread]
        for flag in sorted(accepted[name] - items.get(name, set())):
            problems.append(f"{GUIDE}: the entry for scripts/{name} has no list item that "
                            f"starts with `{flag}` and says what it does")
    for flag, name in sorted(given, key=lambda pair: (pair[1], pair[0])):
        if name in accepted and flag not in accepted[name] | optional[name]:
            problems.append(f"{GUIDE} gives scripts/{name} the flag {flag}, which it does "
                            "not accept")
    everywhere = set().union(*accepted.values(), *optional.values()) if accepted else set()
    for flag in sorted(loose - everywhere):
        problems.append(f"{GUIDE} names the flag {flag}, which no script accepts")
    return problems


def shipped_flags() -> list:
    """Every (script, flag) pair the shipped scripts accept."""
    return [(name, flag) for name in script_names(ROOT) for flag in sorted(
        read_flags((ROOT / "scripts" / name).read_text(encoding="utf-8"))[0])]


@pytest.fixture
def tree(tmp_path):
    """A scratch tree holding the scripts and the guide."""
    root = tmp_path / "tree"
    (root / "docs").mkdir(parents=True)
    shutil.copytree(ROOT / "scripts", root / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(ROOT / GUIDE, root / GUIDE)
    return root


def add_script(tree: Path, source: str, entry: str = "") -> None:
    """Add scripts/new_script.py to the scratch tree, with an entry that ends the guide."""
    (tree / "scripts" / "new_script.py").write_text(source, encoding="utf-8")
    with (tree / GUIDE).open("a", encoding="utf-8") as fh:
        fh.write(f"\n### `new_script.py`\n\n- Run: `python3 scripts/new_script.py`\n{entry}")


def append(tree: Path, text: str) -> None:
    with (tree / GUIDE).open("a", encoding="utf-8") as fh:
        fh.write(f"\n{text}\n")


PARSER = "import argparse\nparser = argparse.ArgumentParser()\n"
NO_ITEM = f"{GUIDE}: the entry for scripts/%s has no list item that starts with `%s` and says what it does"
NOT_ACCEPTED = f"{GUIDE} gives scripts/%s the flag %s, which it does not accept"


def test_the_flags_of_the_shipped_scripts_are_read():
    """Both ways of taking a flag are read, so the tests below hold something."""
    found = dict.fromkeys(script_names(ROOT))
    for name in found:
        found[name] = read_flags((ROOT / "scripts" / name).read_text(encoding="utf-8"))
    assert "--check" in found["generate_class_markdown.py"][0], "a declared option is not read"
    assert found["generate_class_markdown.py"][1] == HELP
    assert {"--fix", "--fix-residue"} <= found["check_cross_references.py"][0], \
        "a flag a script reads from its arguments itself is not read"
    assert found["check_cross_references.py"][1] == set()
    assert not any(unread for _accepted, _optional, unread in found.values())


def test_the_shipped_guide_names_every_flag():
    assert flag_problems(ROOT) == []


def test_the_scratch_copy_is_sound(tree):
    assert flag_problems(tree) == []


def test_a_missing_guide_is_reported(tree):
    (tree / GUIDE).unlink()
    assert flag_problems(tree) == [f"{GUIDE} is missing"]


@pytest.mark.parametrize("name,flag", shipped_flags())
def test_a_flag_taken_out_of_its_entry_is_reported(tree, name, flag):
    """Each flag's list item is the one line that names it: without it the entry fails."""
    guide = tree / GUIDE
    lines, entry, taken = [], None, 0
    for line in guide.read_text(encoding="utf-8").splitlines(keepends=True):
        if HEADING_RE.match(line):
            m = ENTRY_RE.match(line)
            entry = m.group(1) if m else None
        m = ITEM_RE.match(line)
        if entry == name and m and m.group(1) == flag:
            taken += 1
        else:
            lines.append(line)
    assert taken == 1, f"the entry for scripts/{name} has {taken} list items for {flag}"
    guide.write_text("".join(lines), encoding="utf-8")
    assert flag_problems(tree) == [NO_ITEM % (name, flag)]


@pytest.mark.parametrize("source,flags", [
    (PARSER + 'parser.add_argument("--dry-run", action="store_true")\n', ["--dry-run"]),
    (PARSER + 'parser.add_argument("-n", "--dry-run", action="store_true")\n', ["--dry-run", "-n"]),
    (PARSER + 'group = parser.add_mutually_exclusive_group()\ngroup.add_argument("--dry-run")\n',
     ["--dry-run"]),
    ('import sys\ndry = "--dry-run" in sys.argv\n', ["--dry-run"]),
    ('import sys\nfor arg in sys.argv[1:]:\n    if arg == "--dry-run":\n        pass\n', ["--dry-run"]),
])
def test_a_flag_added_to_a_script_is_reported(tree, source, flags):
    add_script(tree, source)
    assert flag_problems(tree) == [NO_ITEM % ("new_script.py", flag) for flag in flags]


@pytest.mark.parametrize("entry", [
    "- Flags:\n  - `--dry-run` writes nothing.\n",
    "- Flags:\n  - `--dry-run <path>` writes to that path.\n",
    "* `--dry-run=<path>` writes to that path.\n",
])
def test_a_list_item_that_leads_with_the_flag_names_it(tree, entry):
    add_script(tree, PARSER + 'parser.add_argument("--dry-run")\n', entry)
    assert flag_problems(tree) == []


@pytest.mark.parametrize("entry,also", [
    ("- Writes: nothing. With `--dry-run`, still nothing.\n", []),
    ("- Flags:\n  - `--dry-run`\n", []),
    ("- Flags:\n  - `--dry-run-all` writes nothing.\n",
     [NOT_ACCEPTED % ("new_script.py", "--dry-run-all")]),
    ("```\n- `--dry-run` writes nothing.\n```\n", []),
    ("## Another section\n\n- `--dry-run` writes nothing.\n", []),
])
def test_a_mention_that_is_no_such_list_item_does_not_name_the_flag(tree, entry, also):
    add_script(tree, PARSER + 'parser.add_argument("--dry-run")\n', entry)
    assert flag_problems(tree) == [NO_ITEM % ("new_script.py", "--dry-run")] + also


def test_a_flag_the_script_does_not_accept_is_reported(tree):
    add_script(tree, PARSER, "- Flags:\n  - `--dry-run` writes nothing.\n")
    assert flag_problems(tree) == [NOT_ACCEPTED % ("new_script.py", "--dry-run")]


def test_a_flag_removed_from_a_script_is_reported(tree):
    script = tree / "scripts" / "generate_class_markdown.py"
    source = script.read_text(encoding="utf-8")
    assert '"--check"' in source
    script.write_text(source.replace('"--check"', '"--compare"'), encoding="utf-8")
    assert flag_problems(tree) == [
        NO_ITEM % ("generate_class_markdown.py", "--compare"),
        NOT_ACCEPTED % ("generate_class_markdown.py", "--check")]


@pytest.mark.parametrize("mention", [
    "Run `python3 scripts/validate_matrix.py --check`.",
    "```bash\npython3 scripts/validate_matrix.py --check\n```",
    "### `generate_stix.py`\n\nThen `scripts/validate_matrix.py --check` runs.",
])
def test_a_flag_after_a_script_path_is_read_as_that_script_s(tree, mention):
    append(tree, mention)
    assert flag_problems(tree) == [NOT_ACCEPTED % ("validate_matrix.py", "--check")]


def test_a_flag_in_a_fenced_block_after_no_script_path_is_not_read(tree):
    append(tree, "### `generate_stix.py`\n\n```bash\ngit clone --filter=blob:none <url>\n```")
    assert flag_problems(tree) == []


def test_a_flag_outside_the_entries_that_no_script_accepts_is_reported(tree):
    append(tree, "## Notes\n\nA `--fix` run writes; a `--mend` run does not.")
    assert flag_problems(tree) == [f"{GUIDE} names the flag --mend, which no script accepts"]


def test_help_may_be_named_for_a_script_with_an_argument_parser_only(tree):
    append(tree, "### `generate_stix.py`\n\n`--help` prints the usage.\n\n"
                 "### `check_technique_pages.py`\n\n`--help` prints the usage.")
    assert flag_problems(tree) == [NOT_ACCEPTED % ("check_technique_pages.py", "--help")]


def test_an_add_argument_call_that_cannot_be_read_is_reported(tree):
    add_script(tree, PARSER + 'names = ["--dry-run"]\nparser.add_argument(*names)\n')
    assert flag_problems(tree) == [
        "scripts/new_script.py, line 4: an add_argument call whose names are not string literals"]
