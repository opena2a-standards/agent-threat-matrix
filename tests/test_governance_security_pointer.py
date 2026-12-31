"""GOVERNANCE.md points to SECURITY.md.

A reader who opens GOVERNANCE.md to learn how a matrix entry is challenged or changed is sent
by a link to SECURITY.md, which says how a vulnerability or a wrong entry is reported and
which findings are sent privately. These tests fail unless SECURITY.md exists at the root of
the repository and GOVERNANCE.md, read from the root, holds a Markdown link whose target is
that file. The target may start with "./" and may carry a fragment or a title. The name in
plain text, a code span, a fenced block or an HTML comment, and a URL that ends in it, are not
such a link: the organization keeps a SECURITY.md of its own.

Only files of the repository are read.
"""

import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = "GOVERNANCE.md"
POLICY = "SECURITY.md"

# Text a Markdown page does not render as a link: comments, fenced blocks and code spans.
NOT_PROSE_RE = re.compile(
    r"<!--.*?-->"
    r"|^ {0,3}(?P<fence>`{3,}|~{3,})[^\n]*\n.*?(?:^ {0,3}(?P=fence)[`~]*[ \t]*$|\Z)"
    r"|(?<!`)(?P<ticks>`+)(?!`).+?(?<!`)(?P=ticks)(?!`)",
    re.S | re.M)
POLICY_LINK_RE = re.compile(
    r"\[[^\[\]]+\]\((?:\./)?" + re.escape(POLICY) + r"(?:#[^)\s]*)?(?:\s+\"[^\"]*\")?\)")


def links_the_policy(text: str) -> bool:
    """Whether a Markdown text holds an inline link, outside code and comments, whose target
    is the SECURITY.md beside it."""
    return POLICY_LINK_RE.search(NOT_PROSE_RE.sub(" ", text)) is not None


def test_the_policy_exists_at_the_root():
    # The folder's listing keeps letter case, where a file system may ignore it.
    assert POLICY in os.listdir(ROOT) and (ROOT / POLICY).is_file(), (
        f"{POLICY} is missing from the root of the repository")


def test_governance_links_the_policy():
    assert links_the_policy((ROOT / PAGE).read_text(encoding="utf-8")), (
        f"{PAGE} has no Markdown link whose target is {POLICY}")


@pytest.mark.parametrize("text", [
    f"Reported the way [{POLICY}]({POLICY}) describes.",
    f"Reported the way [the security\npolicy](./{POLICY}#how-to-report-privately) describes.",
    f'Read `matrix.json`, then [the policy]({POLICY} "How to report"), not `stix/`.',
    f"```sh\nls\n```\n\nSee [{POLICY}]({POLICY}).\n\n```sh\nls\n```\n",
])
def test_a_link_to_the_policy_is_read(text):
    assert links_the_policy(text)


@pytest.mark.parametrize("text", [
    f"Reported the way {POLICY} describes.",
    f"Reported the way [{POLICY}] describes.",
    f"Reported the way `[{POLICY}]({POLICY})` describes.",
    f"```\n[{POLICY}]({POLICY})\n```\n",
    f"~~~markdown\n[{POLICY}]({POLICY})\n~~~\n",
    f"<!-- [{POLICY}]({POLICY}) -->",
    f"[{POLICY}](CONTRIBUTING.md)",
    f"[{POLICY}](docs/{POLICY})",
    f"[{POLICY}]({POLICY.lower()})",
    f"[{POLICY}]({POLICY}.txt)",
    f"[{POLICY}](https://github.com/opena2a-standards/.github/blob/main/{POLICY})",
])
def test_a_text_without_the_link_is_refused(text):
    assert not links_the_policy(text)
