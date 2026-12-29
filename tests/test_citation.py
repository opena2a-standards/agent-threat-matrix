"""CITATION.cff gives the citation README.md gives, at the version the repository states.

README.md tells a researcher to cite the framework as "AI Agent Threat Matrix v1.2" by
OpenA2A at https://threats.opena2a.org, and the repository's root held no CITATION.cff, so
a reference manager had nothing to read. The file is in Citation File Format 1.2.0, and
this test holds it to the rest of the repository so a later version step cannot leave it
behind:

- `cff-version`, `message`, `title`, `authors` and `url` are present, the title is
  "AI Agent Threat Matrix", the url is https://threats.opena2a.org, and OpenA2A stands
  among the authors as an entity (a `name:` entry with no `family-names` or `given-names`);
- `version` is the version of README.md's "**Version X.Y**" line and of the `version`
  field of matrix.json, where matrix.json holds one;
- `date-released`, where the file gives it, is a full date and the day CHANGELOG.md's
  heading of that version states ("## v1.2 (2026-09-08)"); README.md gives only the month;
- `license`, where the file gives it, is the SPDX id of the licence the LICENSE file names.

The file is read as plain text with the standard library: the setup installs no YAML
package. The reader takes the subset of YAML the file is written in: top-level
`key: value` lines, and `authors` as a block list of `key: value` maps.
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CITATION = ROOT / "CITATION.cff"
README = ROOT / "README.md"
MATRIX = ROOT / "matrix.json"
CHANGELOG = ROOT / "CHANGELOG.md"
LICENSE = ROOT / "LICENSE"

TITLE = "AI Agent Threat Matrix"
AUTHOR = "OpenA2A"
URL = "https://threats.opena2a.org"
REQUIRED = ("cff-version", "message", "title", "url", "version")
PERSON_KEYS = ("family-names", "given-names")

KEY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
README_VERSION_RE = re.compile(r"^\*\*Version (\d+(?:\.\d+)+)\*\*", re.MULTILINE)
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The licence names a LICENSE file may open with, and the SPDX id of each.
SPDX_BY_NAME = (
    (re.compile(r"Apache License\s+Version 2\.0\b"), "Apache-2.0"),
    (re.compile(r"\bMIT License\b"), "MIT"),
    (re.compile(r"Creative Commons Attribution 4\.0 International\b"), "CC-BY-4.0"),
)


def scalar(raw):
    """Return the text of a YAML scalar: unquoted, or with its trailing comment cut."""
    raw = (raw or "").strip()
    if raw[:1] in ('"', "'"):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    return re.split(r"[ \t]+#", raw, maxsplit=1)[0].strip() if not raw.startswith("#") else ""


def read_cff(text):
    """Return ({top-level key: value}, [author map, ...]) of a CITATION.cff text."""
    fields, authors, block = {}, [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] not in " \t-":
            m = KEY_RE.match(line)
            block = None
            if m:
                block = m.group(1)
                fields[block] = scalar(m.group(2))
            continue
        if block != "authors":
            continue
        item = line.strip()
        if item.startswith("-"):
            authors.append({})
            item = item[1:].strip()
        m = KEY_RE.match(item)
        if m and authors:
            authors[-1][m.group(1)] = scalar(m.group(2))
    return fields, authors


def readme_version(text):
    m = README_VERSION_RE.search(text)
    return m.group(1) if m else None


def matrix_version(text):
    """Return the `version` field of matrix.json as text, or None where it holds none."""
    value = json.loads(text).get("version")
    return None if value is None else str(value)


def changelog_release_day(text, version):
    """Return the day the `## v<version>` heading of CHANGELOG.md states, or None."""
    head = re.compile(r"^## \[?v?%s\]?(?![\w.])(.*)$" % re.escape(version), re.MULTILINE)
    m = head.search(text)
    day = re.search(r"\d{4}-\d{2}-\d{2}", m.group(1)) if m else None
    return day.group(0) if day else None


def license_spdx(text):
    """Return the SPDX id of the licence a LICENSE text names in its head, or None."""
    head = " ".join(text[:2000].split())
    for name_re, spdx in SPDX_BY_NAME:
        if name_re.search(head):
            return spdx
    return None


def problems(cff, readme, matrix, changelog, licence):
    """Return what is wrong with a CITATION.cff text, given the texts it is held to."""
    found = []
    fields, authors = read_cff(cff)
    for key in REQUIRED:
        if not fields.get(key):
            found.append(f"CITATION.cff: no `{key}`")
    if fields.get("cff-version") and fields["cff-version"] != "1.2.0":
        found.append(f"CITATION.cff: cff-version is {fields['cff-version']!r}, not '1.2.0'")
    if fields.get("title") and fields["title"] != TITLE:
        found.append(f"CITATION.cff: title is {fields['title']!r}, not {TITLE!r}")
    if fields.get("url") and fields["url"] != URL:
        found.append(f"CITATION.cff: url is {fields['url']!r}, not {URL!r}")

    entities = [a for a in authors if a.get("name") and not any(k in a for k in PERSON_KEYS)]
    if AUTHOR not in [a["name"] for a in entities]:
        found.append(f"CITATION.cff: `authors` holds no entity `name: {AUTHOR}` "
                     f"(an entry with `name` and no `family-names` or `given-names`)")

    version = fields.get("version")
    stated = readme_version(readme)
    if stated is None:
        found.append("README.md: no '**Version X.Y**' line to hold the citation's version to")
    elif version and version != stated:
        found.append(f"CITATION.cff: version is {version!r}, README.md states {stated!r}")
    in_matrix = matrix_version(matrix)
    if version and in_matrix is not None and version != in_matrix:
        found.append(f"CITATION.cff: version is {version!r}, matrix.json states {in_matrix!r}")

    if "date-released" in fields:
        day = fields["date-released"]
        released = changelog_release_day(changelog, version or "")
        if not DATE_RE.match(day):
            found.append(f"CITATION.cff: date-released is {day!r}, not a full YYYY-MM-DD date")
        elif released is None:
            found.append(f"CITATION.cff: date-released is {day!r}, and CHANGELOG.md states "
                         f"no release day for version {version!r}")
        elif day != released:
            found.append(f"CITATION.cff: date-released is {day!r}, CHANGELOG.md states "
                         f"{released!r} for version {version!r}")

    if "license" in fields:
        spdx = license_spdx(licence)
        if fields["license"] != spdx:
            found.append(f"CITATION.cff: license is {fields['license']!r}, "
                         f"the LICENSE file names {spdx!r}")
    return found


def texts():
    return {
        "cff": CITATION.read_text(encoding="utf-8"),
        "readme": README.read_text(encoding="utf-8"),
        "matrix": MATRIX.read_text(encoding="utf-8"),
        "changelog": CHANGELOG.read_text(encoding="utf-8"),
        "licence": LICENSE.read_text(encoding="utf-8"),
    }


def without(text, key):
    """Return a CITATION.cff text without the top-level `key` and the block under it."""
    out, skipping = [], False
    for line in text.splitlines():
        if line[:1] not in ("", " ", "\t", "-", "#"):
            skipping = line.startswith(key + ":")
        if not skipping:
            out.append(line)
    return "\n".join(out) + "\n"


def with_field(text, key, value):
    return without(text, key) + f"{key}: {value}\n"


# The repository's own file.

def test_citation_file_exists():
    assert CITATION.is_file(), "CITATION.cff is missing from the repository's root"


def test_citation_matches_the_repository():
    assert problems(**texts()) == []


def test_citation_states_the_fields_the_readme_cites():
    fields, authors = read_cff(CITATION.read_text(encoding="utf-8"))
    assert fields["cff-version"] == "1.2.0"
    assert fields["title"] == TITLE
    assert fields["url"] == URL
    assert fields["message"]
    assert authors == [{"name": AUTHOR}]
    assert fields["version"] == readme_version(README.read_text(encoding="utf-8"))
    assert fields["version"] == matrix_version(MATRIX.read_text(encoding="utf-8"))


def test_readme_cites_the_same_title_author_url_and_version():
    readme = README.read_text(encoding="utf-8")
    fields, _ = read_cff(CITATION.read_text(encoding="utf-8"))
    cited = f'> {AUTHOR}. "{fields["title"]} v{fields["version"]}."'
    line = next((ln for ln in readme.splitlines() if ln.startswith(cited)), None)
    assert line is not None, f"README.md's How to Cite has no line starting {cited!r}"
    assert line.rstrip().endswith(fields["url"])


def test_date_released_is_the_day_the_changelog_states():
    fields, _ = read_cff(CITATION.read_text(encoding="utf-8"))
    released = changelog_release_day(CHANGELOG.read_text(encoding="utf-8"), fields["version"])
    assert fields.get("date-released") == released


def test_license_is_the_spdx_id_of_the_license_file():
    fields, _ = read_cff(CITATION.read_text(encoding="utf-8"))
    assert fields.get("license") == license_spdx(LICENSE.read_text(encoding="utf-8"))


# The check refuses what the task names: a missing field and a version left behind.

@pytest.mark.parametrize("key", ["cff-version", "message", "title", "url", "version"])
def test_missing_field_is_refused(key):
    t = texts()
    t["cff"] = without(t["cff"], key)
    assert f"CITATION.cff: no `{key}`" in problems(**t)


def test_empty_file_is_refused():
    t = texts()
    t["cff"] = ""
    found = problems(**t)
    for key in REQUIRED:
        assert f"CITATION.cff: no `{key}`" in found
    assert any("holds no entity" in p for p in found)


def test_missing_authors_is_refused():
    t = texts()
    t["cff"] = without(t["cff"], "authors")
    assert any("holds no entity" in p for p in problems(**t))


@pytest.mark.parametrize("authors", [
    '  - family-names: "A2A"\n    given-names: "Open"\n',
    '  - name: "OpenA2A"\n    family-names: "A2A"\n',
    '  - name: "Another Body"\n',
    '  - given-names: "OpenA2A"\n',
])
def test_author_that_is_not_the_entity_is_refused(authors):
    t = texts()
    t["cff"] = without(t["cff"], "authors") + "authors:\n" + authors
    assert any("holds no entity" in p for p in problems(**t))


def test_entity_among_other_authors_passes():
    t = texts()
    t["cff"] = (without(t["cff"], "authors") + "authors:\n"
                + '  - family-names: "Doe"\n    given-names: "Jo"\n'
                + f"  - name: {AUTHOR}\n    website: 'https://opena2a.org'\n")
    assert problems(**t) == []


def test_version_behind_the_readme_is_refused():
    t = texts()
    t["readme"] = README_VERSION_RE.sub("**Version 9.9**", t["readme"], count=1)
    found = problems(**t)
    assert any("README.md states '9.9'" in p for p in found)


def test_version_behind_matrix_json_is_refused():
    t = texts()
    data = json.loads(t["matrix"])
    data["version"] = "9.9"
    t["matrix"] = json.dumps(data)
    assert any("matrix.json states '9.9'" in p for p in problems(**t))


def test_changed_citation_version_is_refused():
    t = texts()
    t["cff"] = with_field(t["cff"], "version", '"9.9"')
    found = problems(**t)
    assert any("README.md states" in p for p in found)
    assert any("matrix.json states" in p for p in found)


def test_matrix_without_a_version_field_holds_only_the_readme():
    t = texts()
    data = json.loads(t["matrix"])
    del data["version"]
    t["matrix"] = json.dumps(data)
    assert problems(**t) == []


def test_readme_without_a_version_line_is_refused():
    t = texts()
    t["readme"] = README_VERSION_RE.sub("Version", t["readme"])
    assert any("no '**Version X.Y**' line" in p for p in problems(**t))


@pytest.mark.parametrize("key, value, said", [
    ("cff-version", "1.1.0", "cff-version is '1.1.0'"),
    ("title", '"Agent Threat Matrix"', "title is 'Agent Threat Matrix'"),
    ("url", "https://example.org", "url is 'https://example.org'"),
    ("date-released", "2026-09", "not a full YYYY-MM-DD date"),
    ("date-released", "2026-09-09", "CHANGELOG.md states '2026-09-08'"),
    ("license", "MIT", "the LICENSE file names 'Apache-2.0'"),
])
def test_wrong_value_is_refused(key, value, said):
    t = texts()
    t["cff"] = with_field(t["cff"], key, value)
    assert any(said in p for p in problems(**t))


def test_date_released_with_no_day_in_the_changelog_is_refused():
    t = texts()
    t["changelog"] = "# Changelog\n\n## Unreleased\n\n## v1.2\n\n## v1.1 (2026-06-04)\n"
    assert any("states no release day" in p for p in problems(**t))


def test_optional_fields_may_be_left_out():
    t = texts()
    t["cff"] = without(without(t["cff"], "date-released"), "license")
    assert problems(**t) == []


# The reader.

def test_reader_takes_quotes_comments_and_plain_scalars():
    fields, authors = read_cff(
        "# head\n"
        "cff-version: 1.2.0  # the format\n"
        "title: 'A: B # not a comment'\n"
        'message: "Cite it"\n'
        "authors:\n"
        "  # the body\n"
        "  - name: OpenA2A\n"
        "    website: https://opena2a.org\n"
        "  - family-names: Doe\n"
        "url: https://threats.opena2a.org\n"
        "keywords:\n"
        "  - name: not an author\n"
    )
    assert fields["cff-version"] == "1.2.0"
    assert fields["title"] == "A: B # not a comment"
    assert fields["message"] == "Cite it"
    assert fields["url"] == "https://threats.opena2a.org"
    assert authors == [{"name": "OpenA2A", "website": "https://opena2a.org"},
                       {"family-names": "Doe"}]


def test_changelog_release_day_reads_the_heading_of_the_version():
    text = "## Unreleased\n\n## v1.2 (2026-09-08)\n\n## v1.1 — 2026-06-04\n\n## v1.20 (2027-01-01)\n"
    assert changelog_release_day(text, "1.2") == "2026-09-08"
    assert changelog_release_day(text, "1.1") == "2026-06-04"
    assert changelog_release_day(text, "1.3") is None
    assert changelog_release_day("## v1.2.1 (2026-10-01)\n", "1.2") is None


def test_license_spdx_reads_the_head_of_the_license_file():
    assert license_spdx(LICENSE.read_text(encoding="utf-8")) == "Apache-2.0"
    assert license_spdx("All rights reserved.\n") is None
