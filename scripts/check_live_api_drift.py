#!/usr/bin/env python3
"""Fail when the live registry's threat matrix drifts from this repo's matrix.json.

The registry (api.oa2a.org) serves the matrix that threats.opena2a.org renders.
This repo is the canonical source; the registry is import-derived. The check
compares the metadata and counts that have actually drifted before:

- version: the API hardcoded "1.0" for two months after the spec shipped 1.1
  (rendered in the site header on every page).
- created: the API served the request date as the creation date.
- counts: registry-side migrations once added families, the entries of the top-level
  attackClasses, without memberships.
- records: the API served all 61 techniques without ``family`` and with the family in
  ``attackClass``, under the same ids and counts. Each technique is compared by id on
  its family, canonical class, evidence tier, lab validation, checks and controls.
- README.md: the sentence stating which version the live API labels the matrix
  with, which version this repository is at, and that the counts agree. It is a
  measurement of this same payload, so it is held to it, and it fails once the
  registry catches up until the sentence is removed. The README sentence stating that
  the served attackClass holds the family is held to the payload in the same way.

Read-only over the public endpoint, so it carries no secret. It compares
spec-owned metadata, counts and technique fields only — content fields the registry
legitimately enriches at runtime (threat status, prevalence, evidence entries) are out
of scope.
"""

import json
import os
import re
import sys
import urllib.request

API_URL = "https://api.oa2a.org/api/v1/threat-matrix"

LIVE_CLAIM = "labels the matrix"
LIVE_VERSION = re.compile(r"labels the matrix (\d+(?:\.\d+)*)")
REPO_VERSION = re.compile(r"this repository is at (\d+(?:\.\d+)*)")
COUNTS_CLAIM = "the technique and tactic counts agree"
CLASS_CLAIM = "each technique's `attackClass` holds its family"

# The technique fields the registry imports from matrix.json and does not enrich.
RECORD_FIELDS = ("family", "attackClass", "evidenceTier", "dvaaValidation", "hmaChecks",
                 "oasbControls")


def _version_tuple(value) -> tuple:
    """Parse "1.2" or "1.2.0" into a comparable tuple; anything unparseable sorts lowest."""
    try:
        return tuple(int(part) for part in str(value).split("."))
    except (TypeError, ValueError):
        return ()


def _by_id(matrix: dict) -> dict:
    return {t.get("id"): t for t in matrix.get("techniques") or []}


def serves_family_as_attack_class(live: dict, spec: dict) -> bool:
    """True when no served technique carries ``family`` and each one's ``attackClass`` is
    the family matrix.json gives the technique of that id."""
    served, known = _by_id(live), _by_id(spec)
    return bool(served) and all(
        "family" not in t and tid in known and t.get("attackClass") == known[tid]["family"]
        for tid, t in served.items()
    )


def id_findings(live: dict, spec: dict) -> list:
    """Findings for the technique ids that only one side holds."""
    served, known = set(_by_id(live)), set(_by_id(spec))
    return [
        f"technique ids only in {where}: {', '.join(sorted(map(str, ids)))}"
        for where, ids in (("the live API", served - known), ("matrix.json", known - served))
        if ids
    ]


def record_findings(live: dict, spec: dict) -> list:
    """One finding for each field of RECORD_FIELDS on which a technique both sides hold
    differs, naming every such technique and showing the first one's two values."""
    served, known = _by_id(live), _by_id(spec)
    shared = [tid for tid in known if tid in served]
    findings = []
    for field in RECORD_FIELDS:
        differ = [tid for tid in shared
                  if field not in served[tid] or served[tid][field] != known[tid].get(field)]
        if not differ:
            continue
        first = differ[0]
        value = repr(served[first][field]) if field in served[first] else f"no {field}"
        findings.append(
            f"{field} differs on {len(differ)} of {len(shared)} techniques, such as {first}: "
            f"live API serves {value}, matrix.json says {known[first].get(field)!r} "
            f"({', '.join(differ)})"
        )
    return findings


def readme_findings(readme: str, live: dict, spec: dict) -> list:
    """Findings for each README line that states the live API's matrix version, or that the
    ``attackClass`` it serves holds the family."""
    findings = []
    live_version, spec_version = live.get("version"), spec.get("version")
    for n, line in enumerate(readme.splitlines(), 1):
        where = f"README.md:{n}"
        if CLASS_CLAIM in line and not serves_family_as_attack_class(live, spec):
            findings.append(
                f"{where} says the live API serves the family as attackClass and no family "
                "field, which is not so for every technique it serves, so correct or remove "
                "the paragraph"
            )
        if LIVE_CLAIM not in line:
            continue
        stated = LIVE_VERSION.search(line)
        if not stated:
            findings.append(
                f"{where} states the live API's matrix version, but no version "
                f"number follows {LIVE_CLAIM!r}"
            )
        elif stated.group(1) != str(live_version):
            finding = f"{where} says the live API labels the matrix {stated.group(1)}; it serves {live_version!r}"
            if live_version == spec_version:
                finding += ", the same version as matrix.json, so remove the sentence"
            findings.append(finding)
        elif live_version == spec_version:
            findings.append(
                f"{where} states a version gap, but the live API and matrix.json "
                f"both say {spec_version!r}, so remove the sentence"
            )

        repo = REPO_VERSION.search(line)
        if repo and repo.group(1) != str(spec_version):
            findings.append(f"{where} says this repository is at {repo.group(1)}; matrix.json says {spec_version!r}")

        if COUNTS_CLAIM in line:
            for coll in ("techniques", "tactics"):
                n_live, n_spec = len(live.get(coll) or []), len(spec.get(coll) or [])
                if n_live != n_spec:
                    findings.append(
                        f"{where} says {COUNTS_CLAIM}; {coll}: live API has {n_live}, matrix.json has {n_spec}"
                    )
    return findings


def hollow_classes(live: dict) -> tuple:
    """(the sorted ids of the families that a served technique names and whose entry in
    the served attackClasses is missing or lists no technique, a note or None).

    Each entry of the top-level attackClasses is a family, not a canonical attack class.
    A family served with an empty membership while techniques name it is the exact
    defect that rendered "0 techniques" on the live /classes page. A technique's family
    is read from ``family``. A payload with no technique that carries ``family`` was
    imported while matrix.json still named that field ``attackClass``, a name that now
    holds the canonical attack class, so there the family is read from ``attackClass``,
    and the note says so.
    """
    techniques = live.get("techniques") or []
    note = None
    if any("family" in t for t in techniques):
        families = {t.get("family") for t in techniques}
    else:
        families = {t.get("attackClass") for t in techniques}
        if techniques:
            note = ("the live API serves no technique family field, so each technique's "
                    "attackClass is read as its family, as matrix.json named the field before "
                    "it was renamed family (pending registry re-import)")
    declared = {c["id"] for c in (live.get("attackClasses") or []) if c.get("techniques")}
    return sorted(families - declared - {None}), note


def main() -> int:
    with open("matrix.json") as f:
        spec = json.load(f)
    with open("README.md") as f:
        readme = f.read()

    try:
        with urllib.request.urlopen(API_URL, timeout=30) as resp:
            live = json.load(resp)
    except Exception as e:  # unreachable API is its own (infra) problem — fail loud
        print(f"FAIL: could not fetch {API_URL}: {e}")
        return 1

    failures = []
    notes = []

    for field in ("version", "created"):
        if live.get(field) != spec.get(field):
            finding = f"{field}: live API serves {live.get(field)!r}, matrix.json says {spec.get(field)!r}"
            # A pull request that releases a NEWER matrix version is ahead of the
            # live registry by construction until the registry re-imports after
            # the merge; on pull_request runs that one condition is reported, not
            # failed. Every other drift (an older version, a changed created
            # date, a count, a hollow family) still fails, and push and scheduled
            # runs fail on the version too, because after a merge the registry
            # is the thing that must catch up.
            if (
                field == "version"
                and os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
                and _version_tuple(spec.get(field)) > _version_tuple(live.get(field))
            ):
                notes.append(finding + " (pending registry re-import after merge)")
                continue
            failures.append(finding)

    # An entry of attackClasses is a family, so its count is printed under that name.
    for coll, label in (("tactics", "tactics"), ("techniques", "techniques"),
                        ("attackClasses", "families (attackClasses)"),
                        ("attackPaths", "attackPaths")):
        n_live, n_spec = len(live.get(coll) or []), len(spec.get(coll) or [])
        if n_live != n_spec:
            failures.append(f"{label}: live API has {n_live}, matrix.json has {n_spec}")

    failures.extend(id_findings(live, spec))

    # A pull request that changes a technique is ahead of the registry until the import
    # after the merge, so there a differing field is reported, not failed. Push and
    # scheduled runs fail on it.
    differing = record_findings(live, spec)
    if os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
        notes.extend(f"{finding} (pending registry re-import)" for finding in differing)
    else:
        failures.extend(differing)

    hollow, note = hollow_classes(live)
    if note:
        notes.append(note)
    if hollow:
        failures.append(
            "families that a served technique names and whose live attackClasses entry is "
            f"missing or lists no technique: {', '.join(hollow)}"
        )

    failures.extend(readme_findings(readme, live, spec))

    for n_ in notes:
        print(f"NOTE: {n_}")

    if failures:
        print(f"FAIL: live registry drifts from matrix.json ({len(failures)} finding(s)):")
        for f_ in failures:
            print(f"  - {f_}")
        return 1

    qualifier = f" apart from {len(notes)} noted item(s)" if notes else ""
    print(
        f"Live registry matches matrix.json{qualifier}: version {spec['version']}, "
        f"{len(spec['tactics'])} tactics, {len(spec['techniques'])} techniques, "
        f"{len(spec['attackClasses'])} families, {len(spec['attackPaths'])} attack paths."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
