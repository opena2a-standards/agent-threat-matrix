#!/usr/bin/env python3
"""Render matrix.json as a STIX 2.1 bundle at stix/agent-threat-matrix-bundle.json.

The bundle is derived, never edited: every object id is uuid5 over the matrix's
pinned ``stixNamespace`` and a canonical name, so the same matrix.json always
produces the same bytes, and scripts/validate_matrix.py fails when the committed
bundle no longer matches what this script renders.

Object types and their canonical names:

- ``identity``            ``identity:agent-threat-matrix``   the publishing organization
- ``x-opena2a-tactic``    ``tactic:<tactic id>``            one per tactic
- ``attack-pattern``      ``<technique id>``                one per technique
- ``grouping``            ``class:<family id>``             one per family
- ``course-of-action``    ``oasb:<control id>``             one per distinct OASB control
- ``relationship``        ``rel:<source>:<type>:<target>``  subtechnique-of, mitigates

A grouping holds the techniques of one family, an entry of the top-level ``attackClasses``
of matrix.json, and names the family in ``x_family_id``. A family is not a canonical
attack class. The property was named ``x_attack_class_id``; the canonical name keeps its
prefix ``class:``, so renaming the property changed no grouping id.

``created`` is the matrix ``created`` date and ``modified`` the matrix ``updated``
date, both at midnight UTC. ``created_by_ref`` on every object points at the identity.

Each ``evidence`` entry of a technique becomes one entry of its attack-pattern's
``external_references``, after the matrix and mapping references, in the order of
``evidence``: ``source_name`` is the entry's ``type``, ``url`` its ``reference``, and
``description`` the type and the date, then the note when there is one. A reference that
is not an https URL is refused, since it cannot be an external reference url.

The script also writes evidence-gaps.json, the sorted ids of the techniques whose
``evidence`` is empty or absent, and prints them. scripts/validate_matrix.py fails when
the committed copy differs from that rendering, so the list is never edited by hand: a
technique leaves it when an evidence entry that resolves is added to it in matrix.json
and the file is rendered again.

It writes no-wild-observation.json as well, the sorted ids of the techniques with no wild
observation, by one rule: ``wildSampleCount`` is 0. The rule reads no other field. A
technique's evidence tier may rest on a published report, so an ``observed`` technique is
listed while no wild sample stands behind it, and a technique whose evidence array is empty
is in evidence-gaps.json whatever its count. scripts/validate_matrix.py holds this file to
its rendering in the same way.

A technique's ``runtimeControls`` is not rendered: neither the bundle nor either list
carries it.

Usage::

    python3 scripts/generate_stix.py                  # writes stix/agent-threat-matrix-bundle.json
                                                      # evidence-gaps.json and
                                                      # no-wild-observation.json
    python3 scripts/generate_stix.py --output P       # writes the bundle to P instead
    python3 scripts/generate_stix.py --gaps-output G  # writes the gap list to G instead
    python3 scripts/generate_stix.py --unobserved-output U  # writes the no-observation list to U

Exit 0 on success. Exit 1 when matrix.json references something the bundle cannot
resolve or when the rendered bundle fails its own structural self-check.
"""

import argparse
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "matrix.json"
DEFAULT_OUTPUT = ROOT / "stix" / "agent-threat-matrix-bundle.json"
DEFAULT_GAPS_OUTPUT = ROOT / "evidence-gaps.json"
DEFAULT_UNOBSERVED_OUTPUT = ROOT / "no-wild-observation.json"
GAPS_DESCRIPTION = ("The ids of the techniques in matrix.json whose evidence array is empty or "
                    "absent, sorted. Written by scripts/generate_stix.py from matrix.json, never "
                    "by hand; scripts/validate_matrix.py fails when this file differs from that "
                    "rendering. A technique leaves the list when an evidence entry that resolves is "
                    "added to it in matrix.json and this file is rendered again.")
UNOBSERVED_DESCRIPTION = ("The ids of the techniques in matrix.json with no wild observation, sorted. The "
                          "rule: a technique is listed when its wildSampleCount is 0, so the registry's "
                          "honeypot telemetry held no sample of it at the read wildPrevalenceSource "
                          "records. The evidence tier is not read: a technique may be observed in a "
                          "published report and still be listed here. Written by "
                          "scripts/generate_stix.py from matrix.json, never by hand; "
                          "scripts/validate_matrix.py fails when this file differs from that rendering.")
# The first line of the docstring, which ``python3 -OO`` strips.
DESCRIPTION = "Render matrix.json as a STIX 2.1 bundle at stix/agent-threat-matrix-bundle.json."

SPEC_VERSION = "2.1"
KILL_CHAIN = "agent-threat-matrix"
SOURCE_NAME = "agent-threat-matrix"
TECHNIQUE_URL = "https://threats.opena2a.org/techniques/{id}"
OASB_URL = "https://oasb.ai"
ATTACK_URL = "https://attack.mitre.org/techniques/{path}/"
ATLAS_URL = "https://atlas.mitre.org/techniques/{id}"
SAF_MCP_URL = "https://github.com/secure-agentic-framework/saf-mcp/blob/main/techniques/{id}/README.md"

IDENTITY_NAME = "AI Agent Threat Matrix"
IDENTITY_CANONICAL = "identity:agent-threat-matrix"
BUNDLE_CANONICAL = "bundle:agent-threat-matrix"

# STIX 2.1 common properties every SDO and SRO in the bundle must carry.
COMMON_REQUIRED = ("type", "spec_version", "id", "created", "modified", "created_by_ref")


class GenerationError(Exception):
    pass


def stix_id(namespace: uuid.UUID, stix_type: str, canonical: str) -> str:
    return f"{stix_type}--{uuid.uuid5(namespace, canonical)}"


def timestamp(date: str) -> str:
    return f"{date}T00:00:00.000Z"


def attack_reference(entry: dict) -> dict:
    ext_id = entry["id"]
    path = ext_id.replace(".", "/")
    ref = {"source_name": "mitre-attack", "external_id": ext_id, "url": ATTACK_URL.format(path=path)}
    ref["description"] = mapping_description(entry)
    return ref


def atlas_reference(entry: dict) -> dict:
    ext_id = entry["id"]
    ref = {"source_name": "mitre-atlas", "external_id": ext_id, "url": ATLAS_URL.format(id=ext_id)}
    ref["description"] = mapping_description(entry)
    return ref


def saf_mcp_reference(entry: dict) -> dict:
    ext_id = entry["id"]
    ref = {"source_name": "saf-mcp", "external_id": ext_id, "url": SAF_MCP_URL.format(id=ext_id)}
    ref["description"] = mapping_description(entry)
    return ref


def mapping_description(entry: dict) -> str:
    text = entry["relationship"]
    note = entry.get("note")
    return f"{text}: {note}" if note else text


def evidence_reference(tid: str, entry: dict) -> dict:
    url = entry["reference"]
    if not url.startswith("https://"):
        raise GenerationError(f"{tid}: evidence reference {url!r} is not an https URL")
    text = f"{entry['type']} evidence dated {entry['date']}"
    note = entry.get("note")
    return {"source_name": entry["type"], "url": url,
            "description": f"{text}: {note}" if note else text}


def evidence_gaps(matrix: dict) -> list:
    """The sorted ids of the techniques whose evidence is empty or absent."""
    return sorted(t["id"] for t in matrix["techniques"] if not t.get("evidence"))


def render_gaps(matrix: dict) -> str:
    return json.dumps({"description": GAPS_DESCRIPTION, "ids": evidence_gaps(matrix)}, indent=2) + "\n"


def wild_unobserved(matrix: dict) -> list:
    """The sorted ids of the techniques with no wild observation: a wildSampleCount of 0."""
    return sorted(t["id"] for t in matrix["techniques"] if t["wildSampleCount"] == 0)


def render_unobserved(matrix: dict) -> str:
    return json.dumps({"description": UNOBSERVED_DESCRIPTION, "ids": wild_unobserved(matrix)}, indent=2) + "\n"


def build_bundle(matrix: dict) -> dict:
    namespace = uuid.UUID(matrix["stixNamespace"])
    created = timestamp(matrix["created"])
    modified = timestamp(matrix["updated"])
    identity_id = stix_id(namespace, "identity", IDENTITY_CANONICAL)

    def common(stix_type: str, canonical: str) -> dict:
        return {
            "type": stix_type,
            "spec_version": SPEC_VERSION,
            "id": stix_id(namespace, stix_type, canonical),
            "created": created,
            "modified": modified,
            "created_by_ref": identity_id,
        }

    objects = []

    identity = common("identity", IDENTITY_CANONICAL)
    identity.update({"name": IDENTITY_NAME, "identity_class": "organization"})
    objects.append(identity)

    tactic_ids = {t["id"] for t in matrix["tactics"]}
    for tactic in matrix["tactics"]:
        obj = common("x-opena2a-tactic", f"tactic:{tactic['id']}")
        obj.update({
            "name": tactic["name"],
            "description": tactic["description"],
            "x_shortname": tactic["id"],
            "x_order": tactic["order"],
        })
        objects.append(obj)

    technique_ids = {t["id"] for t in matrix["techniques"]}
    pattern_id_by_technique = {}
    for technique in matrix["techniques"]:
        tid = technique["id"]
        if technique["tactic"] not in tactic_ids:
            raise GenerationError(f"{tid}: tactic {technique['tactic']!r} is not in tactics[]")
        obj = common("attack-pattern", tid)
        refs = [{"source_name": SOURCE_NAME, "external_id": tid, "url": TECHNIQUE_URL.format(id=tid)}]
        refs.extend(attack_reference(e) for e in technique.get("attackMapping", []))
        refs.extend(atlas_reference(e) for e in technique.get("atlasMapping", []))
        refs.extend(saf_mcp_reference(e) for e in technique.get("safMcpMapping", []))
        refs.extend(evidence_reference(tid, e) for e in technique.get("evidence", []))
        obj.update({
            "name": technique["name"],
            "description": technique["description"],
            "external_references": refs,
            "kill_chain_phases": [{"kill_chain_name": KILL_CHAIN, "phase_name": technique["tactic"]}],
            "x_evidence_tier": technique["evidenceTier"],
        })
        objects.append(obj)
        pattern_id_by_technique[tid] = obj["id"]

    for family in matrix["attackClasses"]:
        fid = family["id"]
        members = family.get("techniques", [])
        for tid in members:
            if tid not in technique_ids:
                raise GenerationError(f"family {fid}: member {tid} is not in techniques[]")
        # The prefix "class:" keeps every grouping id it had before the property was renamed.
        obj = common("grouping", f"class:{fid}")
        obj.update({
            "name": family["name"],
            "description": family["description"],
            "context": "unspecified",
            "object_refs": [pattern_id_by_technique[tid] for tid in members],
            "x_family_id": fid,
            "x_category": family["category"],
        })
        objects.append(obj)

    controls = sorted({c for t in matrix["techniques"] for c in t["oasbControls"]},
                      key=lambda c: tuple(int(p) for p in c.split(".")))
    coa_id_by_control = {}
    for control in controls:
        obj = common("course-of-action", f"oasb:{control}")
        obj.update({
            "name": f"OASB {control}",
            "external_references": [{"source_name": "oasb", "external_id": control, "url": OASB_URL}],
        })
        objects.append(obj)
        coa_id_by_control[control] = obj["id"]

    for technique in matrix["techniques"]:
        tid = technique["id"]
        parent = technique.get("parentId")
        if "." in tid:
            if parent is None:
                raise GenerationError(f"{tid}: dotted id without parentId")
            if parent not in technique_ids:
                raise GenerationError(f"{tid}: parentId {parent} is not in techniques[]")
            rel = common("relationship", f"rel:{tid}:subtechnique-of:{parent}")
            rel.update({
                "relationship_type": "subtechnique-of",
                "source_ref": pattern_id_by_technique[tid],
                "target_ref": pattern_id_by_technique[parent],
            })
            objects.append(rel)

    for technique in matrix["techniques"]:
        tid = technique["id"]
        for control in technique["oasbControls"]:
            rel = common("relationship", f"rel:oasb:{control}:mitigates:{tid}")
            rel.update({
                "relationship_type": "mitigates",
                "source_ref": coa_id_by_control[control],
                "target_ref": pattern_id_by_technique[tid],
            })
            objects.append(rel)

    return {
        "type": "bundle",
        "id": stix_id(namespace, "bundle", BUNDLE_CANONICAL),
        "objects": objects,
    }


def self_check(bundle: dict) -> list:
    """Structural STIX checks that need no external library: unique ids, resolving
    references, and the common properties every object must carry."""
    problems = []
    if bundle.get("type") != "bundle" or not str(bundle.get("id", "")).startswith("bundle--"):
        problems.append("bundle: type or id is not a STIX bundle")
    objects = bundle.get("objects", [])
    ids = {}
    for obj in objects:
        oid = obj.get("id")
        if oid in ids:
            problems.append(f"duplicate id: {oid}")
        ids[oid] = obj
    for obj in objects:
        oid = obj.get("id", "<no id>")
        for prop in COMMON_REQUIRED:
            if prop not in obj:
                problems.append(f"{oid}: missing {prop}")
        if obj.get("spec_version") != SPEC_VERSION:
            problems.append(f"{oid}: spec_version is not {SPEC_VERSION}")
        if oid != "<no id>" and not oid.startswith(f"{obj.get('type')}--"):
            problems.append(f"{oid}: id prefix does not match type {obj.get('type')!r}")
        for key, value in obj.items():
            if key == "created_by_ref" or key.endswith("_ref"):
                if value not in ids:
                    problems.append(f"{oid}: {key} {value} does not resolve inside the bundle")
            elif key.endswith("_refs"):
                for ref in value:
                    if ref not in ids:
                        problems.append(f"{oid}: {key} entry {ref} does not resolve inside the bundle")
        if obj.get("type") == "relationship":
            for prop in ("relationship_type", "source_ref", "target_ref"):
                if prop not in obj:
                    problems.append(f"{oid}: relationship missing {prop}")
        if obj.get("type") == "grouping":
            if "context" not in obj:
                problems.append(f"{oid}: grouping missing context")
            if not obj.get("object_refs"):
                problems.append(f"{oid}: grouping has no object_refs")
        if obj.get("type") == "identity" and "identity_class" not in obj:
            problems.append(f"{oid}: identity missing identity_class")
        if obj.get("type") in ("attack-pattern", "course-of-action", "x-opena2a-tactic", "identity", "grouping"):
            if not obj.get("name"):
                problems.append(f"{oid}: missing name")
    created_by = {obj.get("created_by_ref") for obj in objects}
    if len(created_by) != 1:
        problems.append(f"created_by_ref is not the same identity on every object: {sorted(map(str, created_by))}")
    return problems


def render(matrix: dict) -> str:
    bundle = build_bundle(matrix)
    problems = self_check(bundle)
    if problems:
        raise GenerationError("bundle self-check failed:\n  " + "\n  ".join(problems))
    return json.dumps(bundle, indent=2) + "\n"


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="where to write the bundle")
    parser.add_argument("--gaps-output", type=Path, default=DEFAULT_GAPS_OUTPUT,
                        help="where to write the ids of the techniques with no evidence entry")
    parser.add_argument("--unobserved-output", type=Path, default=DEFAULT_UNOBSERVED_OUTPUT,
                        help="where to write the ids of the techniques with no wild observation")
    args = parser.parse_args(argv)

    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    try:
        text = render(matrix)
    except GenerationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    count = text.count('"type": "')
    print(f"wrote {args.output}: {count - 1} STIX objects")
    args.gaps_output.parent.mkdir(parents=True, exist_ok=True)
    args.gaps_output.write_text(render_gaps(matrix), encoding="utf-8")
    gaps = evidence_gaps(matrix)
    listed = f": {', '.join(gaps)}" if gaps else ""
    print(f"wrote {args.gaps_output}: {len(gaps)} of {len(matrix['techniques'])} techniques "
          f"carry no evidence entry{listed}")
    args.unobserved_output.parent.mkdir(parents=True, exist_ok=True)
    args.unobserved_output.write_text(render_unobserved(matrix), encoding="utf-8")
    unobserved = wild_unobserved(matrix)
    listed = f": {', '.join(unobserved)}" if unobserved else ""
    print(f"wrote {args.unobserved_output}: {len(unobserved)} of {len(matrix['techniques'])} techniques "
          f"have no wild observation (wildSampleCount 0){listed}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
