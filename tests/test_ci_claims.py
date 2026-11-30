"""A document that says a script runs in CI names a script that a workflow runs.

README.md said scripts/validate_matrix.py "runs in CI" and the v1.2.0 CHANGELOG entry said
it was wired into the readme-claims CI job, while no workflow under .github/workflows ran
it. Each paragraph or list item that mentions CI is read with the scripts it names, and the
readme-claims job's validate_matrix.py step is pinned as tests/test_atm04.py pins the
canonical-class step.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ("README.md", "CHANGELOG.md", "CONTRIBUTING.md")
SCRIPT_RE = re.compile(r"scripts/[\w.-]+\.py")
CI_RE = re.compile(r"\bCI\b")
ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def blocks(text: str):
    """Yield (first line number, text) for each paragraph or list item outside code fences."""
    block, start, fence = [], 0, None
    for lineno, line in enumerate(text.splitlines(), 1):
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = None
            continue
        if m or not line.strip() or ITEM_RE.match(line):
            if block:
                yield start, " ".join(block)
            block = []
            if m:
                fence = m.group(1)
                continue
        if line.strip():
            if not block:
                start = lineno
            block.append(line.strip())
    if block:
        yield start, " ".join(block)


def test_scripts_said_to_run_in_ci_are_run_by_a_workflow():
    workflow_dir = ROOT / ".github" / "workflows"
    workflows = "".join(p.read_text(encoding="utf-8")
                        for p in sorted([*workflow_dir.glob("*.yml"), *workflow_dir.glob("*.yaml")]))
    paths = [ROOT / rel for rel in DOCS] + sorted((ROOT / "docs").rglob("*.md"))
    unrun = []
    for path in paths:
        for lineno, block in blocks(path.read_text(encoding="utf-8")):
            if not CI_RE.search(block):
                continue
            for script in sorted(set(SCRIPT_RE.findall(block))):
                if script not in workflows:
                    unrun.append(f"{path.relative_to(ROOT)}:{lineno}: {script}")
    assert not unrun, "said to run in CI, but no workflow runs it: " + ", ".join(unrun)


def test_blocks_split_list_items_and_skip_fences():
    text = ("Intro line\nwraps here.\n\n- one\n  continued\n- two\n\n```sh\n# CI scripts/x.py\n```\nlast\n")
    assert list(blocks(text)) == [(1, "Intro line wraps here."), (4, "- one continued"),
                                  (6, "- two"), (11, "last")]


def _readme_claims_job() -> str:
    wf = (ROOT / ".github" / "workflows" / "claims.yml").read_text(encoding="utf-8")
    return wf.split("readme-claims:", 1)[1].split("live-api-drift:", 1)[0]


def _step_lines(job: str, script: str) -> list[str]:
    """The step block that runs script: its lines up to the next step or job."""
    lines = job.splitlines()
    start = next(i for i, l in enumerate(lines) if f"scripts/{script}" in l and "run:" in l)
    while not lines[start].lstrip().startswith("- "):
        start -= 1
    block = [lines[start]]
    for line in lines[start + 1:]:
        if line.lstrip().startswith("- ") or line.strip().endswith(":") and not line.startswith(" " * 8):
            break
        block.append(line)
    return block


def test_readme_claims_job_runs_validate_matrix():
    """The readme-claims job runs scripts/validate_matrix.py in a named step whose verdict stands."""
    job = _readme_claims_job()
    assert re.search(r"run: python3 scripts/validate_matrix\.py\s*$", job, re.M), \
        "readme-claims job has no step running python3 scripts/validate_matrix.py"
    block = _step_lines(job, "validate_matrix.py")
    assert re.match(r"\s*- name: .+", block[0]), "the step carries a name like its siblings"
    run_lines = [l for l in block if "run:" in l]
    assert len(run_lines) == 1
    assert run_lines[0].split("run:", 1)[1].strip() == "python3 scripts/validate_matrix.py"
    assert not any(re.match(r"\s*(if|continue-on-error):", l) for l in block)
