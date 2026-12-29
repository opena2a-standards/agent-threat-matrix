"""CONTRIBUTING.md points to SECURITY.md.

SECURITY.md at the root of the repository says how a vulnerability or a wrong matrix entry is
reported, and which of those reports must not be detailed in a public issue or pull request.
A contributor who opens CONTRIBUTING.md first is sent there by a link, and CONTRIBUTING.md
restates neither the contact nor the procedure, so there is one place to keep them. These
tests hold three properties, each on the shipped pages and then on a copy in which the
property is broken:

- SECURITY.md exists at the root of the repository, under that exact name;
- CONTRIBUTING.md has a Markdown link whose target is SECURITY.md: an inline link or a
  reference definition, outside code, whose destination is a relative path that ends in the
  file name SECURITY.md. A fragment and a title are allowed. The name in plain text, a code
  span, a line of a fenced block and a URL are not such a link;
- the target of each such link, read from the folder CONTRIBUTING.md is in, is an existing
  file, and one of them is the SECURITY.md of the root.

Only files of the repository are read.
"""

import os
import re
import shutil
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "CONTRIBUTING.md"
POLICY = "SECURITY.md"
# The link CONTRIBUTING.md ships with, and the anchor the tests below rewrite.
SHIPPED_LINK = f"[{POLICY}]({POLICY})"

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
# An inline link, with its destination bare or in angle brackets and an optional title, and
# a reference definition on a line of its own.
INLINE_LINK_RE = re.compile(r"\]\(\s*(?:<([^>\n]*)>|([^)\s]*))(?:\s+[^)\n]*)?\)")
REFERENCE_RE = re.compile(r"^ {0,3}\[[^\]\n]+\]:\s*(?:<([^>\n]*)>|(\S+))")
SCHEME_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//)", re.I)


def prose_lines(text: str) -> list:
    """The lines of a Markdown text that are outside fenced code blocks, with each code span
    replaced by a space."""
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
        lines.append(CODE_SPAN_RE.sub(" ", line))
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


def target_path(target: str) -> str:
    """The path of a link destination: without its fragment and query, percent-decoded."""
    return unquote(target.partition("#")[0].partition("?")[0])


def names_the_policy(target: str) -> bool:
    """Whether a link destination is a relative path that ends in the file name SECURITY.md."""
    return not SCHEME_RE.match(target) and target_path(target).rpartition("/")[2] == POLICY


def is_file_by_that_name(path: Path) -> bool:
    """Whether `path` is a file whose folder lists it under exactly that name. A file system
    that ignores case finds security.md for SECURITY.md; the folder's listing does not."""
    return path.is_file() and path.name in os.listdir(path.parent)


def pointer_problems(root: Path) -> list:
    """One line for each way the tree at `root` breaks a property this module holds. An empty
    list means CONTRIBUTING.md points to the SECURITY.md of the root."""
    problems = []
    policy = root / POLICY
    if not is_file_by_that_name(policy):
        problems.append(f"{POLICY} is missing from the root of the repository")
    page = root / PAGE
    if not page.is_file():
        return problems + [f"{PAGE} is missing"]

    targets = [t for t in link_targets(page.read_text(encoding="utf-8")) if names_the_policy(t)]
    if not targets:
        return problems + [f"{PAGE} has no Markdown link whose target is {POLICY}"]
    unresolved = [t for t in targets
                  if not is_file_by_that_name((page.parent / target_path(t)).resolve())]
    problems += [f"{PAGE}: link {t} names no file when read from the folder of {PAGE}"
                 for t in unresolved]
    # Every link names a file, and none of those files is the policy of the root.
    if not unresolved and policy.resolve() not in {
            (page.parent / target_path(t)).resolve() for t in targets}:
        problems.append(f"{PAGE}: no link reaches the {POLICY} of the root")
    return problems


@pytest.fixture
def tree(tmp_path):
    """A scratch tree holding the two shipped pages."""
    root = tmp_path / "tree"
    root.mkdir()
    for rel in (PAGE, POLICY):
        shutil.copyfile(ROOT / rel, root / rel)
    return root


def rewrite(root: Path, old: str, new: str) -> None:
    page = root / PAGE
    text = page.read_text(encoding="utf-8")
    assert old in text, f"{PAGE} no longer holds {old!r}; this test needs another anchor"
    page.write_text(text.replace(old, new), encoding="utf-8")


def test_the_policy_exists_at_the_root():
    assert POLICY in os.listdir(ROOT), f"{POLICY} is missing from the root of the repository"
    assert (ROOT / POLICY).is_file(), f"{POLICY} at the root of the repository is not a file"


def test_contributing_links_the_policy():
    targets = [t for t in link_targets((ROOT / PAGE).read_text(encoding="utf-8"))
               if names_the_policy(t)]
    assert targets, f"{PAGE} has no Markdown link whose target is {POLICY}"


def test_the_link_resolves_from_the_folder_of_contributing():
    page = ROOT / PAGE
    targets = [t for t in link_targets(page.read_text(encoding="utf-8")) if names_the_policy(t)]
    dests = [(page.parent / target_path(t)).resolve() for t in targets]
    for target, dest in zip(targets, dests):
        assert is_file_by_that_name(dest), f"{PAGE}: link {target} names no file"
    assert (ROOT / POLICY).resolve() in dests


def test_the_shipped_pages_are_sound():
    assert pointer_problems(ROOT) == []


def test_the_scratch_copy_is_sound(tree):
    assert pointer_problems(tree) == []


def test_a_missing_policy_is_reported(tree):
    (tree / POLICY).unlink()
    assert pointer_problems(tree) == [
        f"{POLICY} is missing from the root of the repository",
        f"{PAGE}: link {POLICY} names no file when read from the folder of {PAGE}",
    ]


def test_a_policy_under_another_name_is_reported(tree):
    (tree / POLICY).rename(tree / "security-policy.md")
    assert f"{POLICY} is missing from the root of the repository" in pointer_problems(tree)


def test_a_policy_that_is_a_folder_is_reported(tree):
    (tree / POLICY).unlink()
    (tree / POLICY).mkdir()
    assert f"{POLICY} is missing from the root of the repository" in pointer_problems(tree)


def test_a_missing_contributing_page_is_reported(tree):
    (tree / PAGE).unlink()
    assert pointer_problems(tree) == [f"{PAGE} is missing"]


@pytest.mark.parametrize("replacement", [
    POLICY,
    f"`{POLICY}`",
    f"`{SHIPPED_LINK}`",
    f"``{SHIPPED_LINK}``",
    f"[{POLICY}]",
    f"[{POLICY}](GOVERNANCE.md)",
    f"[{POLICY}](https://github.com/opena2a-standards/.github/blob/main/{POLICY})",
    f"[{POLICY}](//example.invalid/{POLICY})",
    f"[{POLICY}](NOT-{POLICY})",
    f"[{POLICY}]({POLICY}.txt)",
    f"[{POLICY}]({POLICY.lower()})",
    f"[{POLICY}](#{POLICY})",
])
def test_a_page_without_the_link_is_reported(tree, replacement):
    rewrite(tree, SHIPPED_LINK, replacement)
    assert pointer_problems(tree) == [f"{PAGE} has no Markdown link whose target is {POLICY}"]


def test_a_link_inside_a_code_fence_is_not_a_link(tree):
    rewrite(tree, SHIPPED_LINK, "the security policy")
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write(f"\n```\n{SHIPPED_LINK}\n```\n\n~~~markdown\n[policy]: {POLICY}\n~~~\n")
    assert pointer_problems(tree) == [f"{PAGE} has no Markdown link whose target is {POLICY}"]


@pytest.mark.parametrize("target", [
    f"docs/{POLICY}",
    f"../{POLICY}",
    f"./policy/{POLICY}",
    f"/{POLICY}",
])
def test_a_link_that_does_not_resolve_is_reported(tree, target):
    rewrite(tree, SHIPPED_LINK, f"[{POLICY}]({target})")
    assert pointer_problems(tree) == [
        f"{PAGE}: link {target} names no file when read from the folder of {PAGE}"]


def test_a_second_link_that_does_not_resolve_is_reported(tree):
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write(f"\nSee also [the policy](docs/{POLICY}#how-to-report-privately).\n")
    assert pointer_problems(tree) == [
        f"{PAGE}: link docs/{POLICY}#how-to-report-privately names no file when read from "
        f"the folder of {PAGE}"]


def test_a_link_to_another_file_of_that_name_is_reported(tree):
    (tree / "docs").mkdir()
    (tree / "docs" / POLICY).write_text("# Another page\n", encoding="utf-8")
    rewrite(tree, SHIPPED_LINK, f"[{POLICY}](docs/{POLICY})")
    assert pointer_problems(tree) == [f"{PAGE}: no link reaches the {POLICY} of the root"]


def test_a_link_to_a_folder_of_that_name_is_reported(tree):
    (tree / "docs" / POLICY).mkdir(parents=True)
    rewrite(tree, SHIPPED_LINK, f"[{POLICY}](docs/{POLICY})")
    assert pointer_problems(tree) == [
        f"{PAGE}: link docs/{POLICY} names no file when read from the folder of {PAGE}"]


@pytest.mark.parametrize("link", [
    f"[the security policy]({POLICY})",
    f"[the security policy](./{POLICY})",
    f"[the security policy](<{POLICY}>)",
    f'[the security policy]({POLICY} "How to report")',
    f"[the security policy]({POLICY}#how-to-report-privately)",
    f"[the security policy](SECURITY%2Emd)",
    f"[the security policy][policy]\n\n[policy]: {POLICY}",
    f"[the security policy][policy]\n\n[policy]: <./{POLICY}> 'How to report'",
])
def test_each_form_of_the_link_passes(tree, link):
    rewrite(tree, SHIPPED_LINK, "the security policy")
    with (tree / PAGE).open("a", encoding="utf-8") as fh:
        fh.write(f"\nA vulnerability is reported the way {link} describes.\n")
    assert pointer_problems(tree) == []


def test_a_code_span_beside_the_link_does_not_hide_it(tree):
    rewrite(tree, SHIPPED_LINK, f"`{POLICY}` ({SHIPPED_LINK}), not `matrix.json`,")
    assert pointer_problems(tree) == []


def test_the_link_is_read_from_the_folder_of_contributing(tree):
    # The same destination that resolves beside the page names nothing one folder up, so the
    # link is read from the page's folder and not from the folder the test runs in.
    nested = tree / "nested"
    nested.mkdir()
    shutil.copyfile(tree / PAGE, nested / PAGE)
    assert pointer_problems(nested) == [
        f"{POLICY} is missing from the root of the repository",
        f"{PAGE}: link {POLICY} names no file when read from the folder of {PAGE}",
    ]
    rewrite(nested, SHIPPED_LINK, f"[{POLICY}](../{POLICY})")
    shutil.copyfile(tree / POLICY, nested / POLICY)
    assert pointer_problems(nested) == [f"{PAGE}: no link reaches the {POLICY} of the root"]
