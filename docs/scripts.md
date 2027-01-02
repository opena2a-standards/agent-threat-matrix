# Scripts

What each Python script in [`scripts/`](../scripts/) does, how to run it, which files it writes and whether it needs the network. The scripts are in three groups:

- [Checks](#checks) compare files of this repository with each other and exit 1 when a rule fails. Run them before you open a pull request.
- [Generators](#generators) render a committed file or folder from `matrix.json` and other files of this repository. Run them after you change `matrix.json`.
- [Tools that read outside sources](#tools-that-read-outside-sources) compare this repository with a live API or an upstream project, or copy data from one into it.

Run every command from the repository's root. "Writes: nothing" means that no file of the repository changes. An entry with a "Flags" list names there each flag the script accepts, as it is typed; a script whose entry has no such list accepts none. The docstring at the top of each script gives its full rules and exit codes.

## After a change to matrix.json

Set `updated` in `matrix.json` to the day of the change, which `scripts/validate_matrix.py` requires, then render what is derived from the file:

```bash
python3 scripts/generate_class_markdown.py
python3 scripts/generate_stix.py
python3 scripts/build_technique_crosswalk.py
python3 scripts/check_technique_pages.py --fix
python3 scripts/check_readme_claims.py --fix
python3 scripts/check_cross_references.py --fix
```

A `--fix` run writes only the text the script renders from data. It still exits 1 for a finding that a person has to settle, such as a count in prose or the placement of a new technique.

## Checks

None of these needs the network. The [Claims workflow](../.github/workflows/claims.yml) runs them on every pull request, most in a step of their own; `scripts/check_governance.py` and `scripts/check_technique_crosswalk.py` run there as part of the tests. The workflow also runs `python3 scripts/generate_class_markdown.py --check`, described under [Generators](#generators).

### `validate_matrix.py`

Validates `matrix.json` against its schema in `schema/` and against the rules the schema cannot state, such as ids that resolve and evidence entries that name a source the repository records. It also fails when `technique-ids.json`, `published-technique-ids.json` or `evidence-sources.json` breaks its rules, or when the STIX bundle, `evidence-gaps.json` or `no-wild-observation.json` differs from a fresh rendering.

- Run: `python3 scripts/validate_matrix.py`
- Writes: nothing. It renders the comparison copies into a temporary directory.
- Network: no

### `check_readme_claims.py`

Checks the counts, version, technique ids and other figures stated in `README.md` and the pages it hands its reference text to against `matrix.json`, `related-projects.json`, `CHANGELOG.md`, the schema and the STIX bundle. It also fails when the family tables on `docs/attack-classes.md` differ from their rendering.

- Run: `python3 scripts/check_readme_claims.py`
- Flags:
  - `--fix` rewrites the family tables on `docs/attack-classes.md` from `matrix.json`, and leaves every other claim to be checked as without it.
- Writes: nothing. With `--fix`, it rewrites the family tables on `docs/attack-classes.md`.
- Network: no

### `check_technique_pages.py`

Checks the lines of each page in `techniques/` that repeat data from `matrix.json`, and the whole of each page in `tactics/` and of `docs/data-sources.md`, against their rendering. The control titles in the Mitigation sections come from `related-projects.json`.

- Run: `python3 scripts/check_technique_pages.py`
- Flags:
  - `--fix` rewrites each line, section and page that differs from its rendering, and still exits 1 for a finding it has no single place to write, such as a missing or repeated line.
- Writes: nothing. With `--fix`, it rewrites those lines in `techniques/`, the pages in `tactics/` and `docs/data-sources.md`.
- Network: no

### `check_cross_references.py`

Checks that every technique in `matrix.json` sits in exactly one of the two published lists in `cross-references/`, and that the generated counts there are current. It also holds the crosswalk entries in `matrix.json` to their review record, `crosswalks/review.json`, and each residue page in `crosswalks/` to its record.

- Run: `python3 scripts/check_cross_references.py`
- Flags:
  - `--fix` rewrites the generated block of `cross-references/technique-overlap-index.md` from `matrix.json` and the mapping table, and writes nothing when a marker of the block is missing or out of order.
  - `--fix-residue` writes each residue page in `crosswalks/` from its record, and leaves the page of a record that fails the check as it is.
- Writes: nothing. With `--fix`, it rewrites the generated block of `cross-references/technique-overlap-index.md`; with `--fix-residue`, it writes the residue pages, such as `crosswalks/saf-mcp-residue.md`.
- Network: no

### `check_technique_crosswalk.py`

Checks that `crosswalks/technique-crosswalk.json` matches a fresh rendering and that every id in it resolves in its own vendored list. It also checks the form of the pins under `vendor/` and that `mappings/hackmyagent-checks.json` holds one valid entry for each vendored check id.

- Run: `python3 scripts/check_technique_crosswalk.py`
- Writes: nothing
- Network: no. `scripts/check_vendor_integrity.py` is the half that compares the vendored files with their sources.

### `check_canonical_classes.py`

Checks that `canonical-classes.json` places every technique id of `matrix.json` in the `primary` array of exactly one of the ten canonical attack classes. It also checks that each technique's `attackClass` names that class, and that the file's `matrixVersion` and `matrixCommit` stamps are valid.

- Run: `python3 scripts/check_canonical_classes.py`
- Writes: nothing
- Network: no

### `check_attribution.py`

Checks that `ATTRIBUTION.md` places every technique id of `matrix.json` in exactly one of its two lists, externally contributed or authored in-house. Every external entry must name the issue or pull request it arrived in and carry a credit or the declined marker.

- Run: `python3 scripts/check_attribution.py`
- Writes: nothing
- Network: no

### `check_evidence_tiers.py`

Checks that every evidence tier definition written on `docs/evidence-tiers.md`, `CONTRIBUTING.md`, `EVIDENCE_AUDIT.md` and `README.md` quotes the canonical definition in `docs/evidence-tiers.md` word for word. All of these pages but `README.md` must define every tier of the schema.

- Run: `python3 scripts/check_evidence_tiers.py`
- Writes: nothing
- Network: no

### `check_docs_prose.py`

Checks the prose of the repository's Markdown files for dashes used as punctuation, for sections named "Why this exists" or "Why this matters", and for `attack class` written without `canonical` in front. [CONTRIBUTING.md](../CONTRIBUTING.md#checking-documentation-prose) says how to rewrite a finding and which files are left out.

- Run: `python3 scripts/check_docs_prose.py`
- Writes: nothing
- Network: no

### `check_governance.py`

Checks that `GOVERNANCE.md` exists, links the organization's governance and contributing pages, and names only paths, relative links and heading fragments that resolve. It also checks that `CONTRIBUTING.md` and `README.md` link that page, and that each pattern in `.github/CODEOWNERS`, when the file is present, matches a path.

- Run: `python3 scripts/check_governance.py`
- Writes: nothing
- Network: no

## Generators

Each file named under "Writes" here is committed and is not edited by hand: change the source, run the generator and commit both.

### `generate_class_markdown.py`

Renders one page per family, an entry of `attackClasses` in `matrix.json`, and removes the page of a family that is gone. With `--check` it compares instead, and exits 1 when a page differs, is missing or is stale.

- Run: `python3 scripts/generate_class_markdown.py`
- Flags:
  - `--check` writes nothing, and exits 1 when `attack-classes/` differs from a fresh rendering.
- Writes: the family pages, `attack-classes/*.md`. With `--check`, nothing.
- Network: no

### `generate_stix.py`

Renders `matrix.json` as a STIX 2.1 bundle. It also writes the list of techniques with no evidence entry and the list of techniques whose `wildSampleCount` is 0.

- Run: `python3 scripts/generate_stix.py`
- Flags:
  - `--output <path>` writes the STIX bundle to that path, not to `stix/agent-threat-matrix-bundle.json`.
  - `--gaps-output <path>` writes the list of techniques with no evidence entry to that path, not to `evidence-gaps.json`.
  - `--unobserved-output <path>` writes the list of techniques whose `wildSampleCount` is 0 to that path, not to `no-wild-observation.json`.
- Writes: `stix/agent-threat-matrix-bundle.json`, `evidence-gaps.json` and `no-wild-observation.json`, or the paths the flags name.
- Network: no

### `build_technique_crosswalk.py`

Renders the crosswalk that joins each technique to its HackMyAgent checks, OASB-1 controls, AIIS signatures and DVAA scenarios. It reads `matrix.json`, `technique-ids.json`, the pinned copies under `vendor/` and `mappings/hackmyagent-checks.json`.

- Run: `python3 scripts/build_technique_crosswalk.py`
- Writes: `crosswalks/technique-crosswalk.json`
- Network: no

## Tools that read outside sources

Three of these open a network connection. The other three read a clone or checkout of another repository that is already on your disk, so only getting that copy needs the network.

### `check_live_api_drift.py`

Fetches the matrix the live API serves and compares it with `matrix.json`: the version, the created date, the counts, the technique ids and a set of fields on each technique. It exits 1 on a difference and when the API cannot be reached.

- Run: `python3 scripts/check_live_api_drift.py`
- Writes: nothing
- Network: yes, `https://api.oa2a.org/api/v1/threat-matrix`

### `check_vendor_integrity.py`

Fetches each source pinned in a `vendor/<source>/VENDOR.json` at its pin and compares every vendored file with it byte for byte. It needs `git`, and `npm` and `node` for a source that is a package; it exits 1 on a difference and 3 when a source cannot be reached.

- Run: `python3 scripts/check_vendor_integrity.py`
- Flags:
  - `--override <source>=<location>` fetches that source from the location, a git URL or a local repository path for a git source and a local tarball for a package; it may be given once for each source.
  - `--retry-delay <seconds>` sets the wait before the second attempt at a fetch, which is doubled before the third; the default is 5.
- Writes: nothing. It fetches into a temporary directory.
- Network: yes, GitHub over HTTPS for a git source and the package's registry for a package. With `--override`, a source is read from another location, which may be local.

### `sync_wild_prevalence.py`

Copies each technique's `wildPrevalence` and `wildSampleCount` from the registry's API into `matrix.json`, with the `honeypot-telemetry` evidence entries that cite the read. It copies them only for a closed period the response names, and refuses to rewrite a value already held for a period.

- Run: `python3 scripts/sync_wild_prevalence.py`, or with `--check` to see whether a newer closed period is served
- Flags:
  - `--payload <file>` reads a response saved from the endpoint, not a fresh one, and needs `--read-date`.
  - `--read-date <YYYY-MM-DD>` gives the date the `--payload` response was read, and is refused without `--payload`.
  - `--check` writes no file, and exits 0 when `matrix.json` holds the values of the closed period the response serves or the response names no period, 1 when it serves a closed period that `matrix.json` does not hold, and 2 on any other refusal.
- Writes: `matrix.json`, then the files rendered from it: those of `scripts/generate_stix.py`, `scripts/build_technique_crosswalk.py` and `scripts/check_technique_pages.py --fix`. With `--check`, nothing.
- Network: yes, `https://api.oa2a.org/api/v1/threat-matrix`. With `--payload <file> --read-date <YYYY-MM-DD>`, it reads a saved response instead.

### `pin_evidence_sources.py`

Reads a git clone of DVAA at one commit and pins the scenario pages and challenges that back `lab-reproduction` evidence. It then writes the evidence entries those pins back into `matrix.json`.

- Run: `python3 scripts/pin_evidence_sources.py --dvaa <clone>`, with `--check` to compare the clone with the recorded pins instead
- Flags:
  - `--dvaa <clone>` names the git clone of DVAA to read, and is required.
  - `--head <commit>` reads the clone at that commit, not at its `HEAD`.
  - `--check` reads the clone at the head `evidence-sources.json` records, writes nothing, and exits 1 when that file, apart from `read`, or the DVAA entries in `matrix.json` differ from what the clone holds there; it takes no `--head`.
- Writes: `evidence-sources.json` and `matrix.json`, then the files rendered from `matrix.json`: those of `scripts/generate_stix.py`, `scripts/build_technique_crosswalk.py` and `scripts/check_technique_pages.py --fix`. With `--check`, nothing.
- Network: no connection of its own. It reads the local clone `--dvaa` names.

### `build_crosswalk_index.py`

Builds the snapshots of outside technique ids and names that `tests/test_crosswalks.py` resolves the crosswalk entries of `matrix.json` against. It reads an ATT&CK bundle and an ATLAS release file, a clone of SAF-MCP, or all three, and needs PyYAML for the ATLAS and SAF-MCP files; [crosswalks/README.md](../crosswalks/README.md#refreshing-against-a-newer-release) gives the steps of a refresh.

- Run: `python3 scripts/build_crosswalk_index.py <enterprise-attack-release.json> <ATLAS-release.yaml>`, or `python3 scripts/build_crosswalk_index.py --saf-mcp <clone>`
- Flags:
  - `--saf-mcp <clone>` reads the SAF-MCP technique registry from the commit that git clone has checked out.
  - `--attack-release <release>` gives the ATT&CK release, such as `20.0`, for a bundle whose file name carries none.
  - `--atlas-release <release>` gives the ATLAS release, such as `2026.09`, for a file whose name carries none.
  - `--read <YYYY-MM-DD>` sets the read date the snapshots record, which is otherwise the day of the run.
  - `--out <directory>` writes the snapshots into that directory, not into `crosswalks/`.
- Writes: `crosswalks/attack-release.json` and `crosswalks/atlas-release.json`, `crosswalks/saf-mcp-release.json`, or all three.
- Network: no connection of its own. It reads local files and the local clone.

### `derive_class_checks.py`

Sets the `hmaChecks` of each family in `matrix.json` from `TAXONOMY_MAP` in a checkout of HackMyAgent, and prints each check whose code names no family. It does not move `updated` or render any other file, so follow it with the steps under [After a change to matrix.json](#after-a-change-to-matrixjson).

- Run: `python3 scripts/derive_class_checks.py <hackmyagent-checkout>`; without the argument it reads `../hackmyagent`
- Writes: `matrix.json`
- Network: no connection of its own. It reads the local checkout.
