# Technique-level crosswalks

Each technique in [`matrix.json`](../matrix.json) carries three optional cross-reference arrays,
`attackMapping`, `atlasMapping` and `safMcpMapping`. Each entry names an external technique id, the SKOS
relation between the matrix technique and it (`exactMatch`, `closeMatch`, `broadMatch`,
`narrowMatch` or `relatedMatch`), and a note that names the release the id was read against.
This directory holds the resolvable snapshot of those releases, the residue the crosswalk
leaves and the record of the review each entry passed.
[Data files](#data-files) has an entry for each JSON file here.

The mappings were read from the release data itself, a git clone of each published data
repository, not a REST walk:

- `attack-release.json`: the current techniques of MITRE ATT&CK Enterprise 20.0, from
  [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data).
- `atlas-release.json`: the techniques of MITRE ATLAS release 2026.09, from
  [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data).
- `saf-mcp-release.json`: the active techniques of SAF-MCP, the Secure Agentic Framework for
  Model Context Protocol, formerly named SAFE-MCP, from
  [secure-agentic-framework/saf-mcp](https://github.com/secure-agentic-framework/saf-mcp). The
  project had published no release on the read date, so the release is a commit,
  `d3d40297c478d2680d315399b6aaf317e5aa15b8`, written as its first 12 characters. The names
  and ids are read from `research/framework-model.yml`; the 8 techniques marked deprecated
  there are left out.

SAF-MCP licenses its technique documentation under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), copyright Secure Agentic Framework a
Series of LF Projects, LLC. `saf-mcp-release.json` reproduces technique ids and names from it,
unchanged, and none of its descriptions; the notes and reasons here are this repository's words.

Each file records the framework, the release, the source repository and the read date, and an
`id -> name` map of that release's techniques. `scripts/build_crosswalk_index.py` distils them
from a local clone; it is a provenance tool, not a CI step, because the external repositories
are not vendored here.

[`unmapped.md`](unmapped.md) lists the techniques with no counterpart in the ATT&CK or ATLAS
release. It is derived from `matrix.json` and checked against it. It keeps that meaning now that
there is a third catalog: SAF-MCP is centered on one protocol, so a technique it does not name is
a different finding from one that neither general catalog names.

[`saf-mcp-residue.md`](saf-mcp-residue.md) lists what the SAF-MCP crosswalk leaves on both sides:
the matrix techniques with no SAF-MCP counterpart, and the SAF-MCP techniques no matrix technique
maps to, each of those with a word on whether the matrix may be missing it. The page is rendered
from [`saf-mcp-residue.json`](saf-mcp-residue.json), which holds the reasons and is written by
hand. `python3 scripts/check_cross_references.py` fails when that record lists an id that is
mapped, leaves out one that is not, or gives no reason, and when the page differs from its
rendering; `python3 scripts/check_cross_references.py --fix-residue` writes the page.

[`review.json`](review.json) is the entry-review record: a row for each admitted entry with its
relation and the sha256 of its note, the entries withdrawn on review, and the techniques with
no ATT&CK or ATLAS entry, against the releases it names. It is written from the review of each entry against
the named release, never generated from `matrix.json`. `python3 scripts/check_cross_references.py`,
which CI runs, fails when an entry has no row or differs from its row in relation or note, when
a row matches no entry, when a withdrawn entry is present, and when the unmapped list or the
releases differ, so an entry no review admitted does not pass it.

`tests/test_crosswalks.py` resolves every id of the three arrays against the
snapshot for its framework, so a mapping that names an id absent from the named release fails;
asserts the unmapped list equals the techniques carrying neither an `attackMapping` nor an
`atlasMapping`; and asserts the notes name
the release each snapshot records. The Claims workflow runs it with the rest of the tests; run
it alone with `python3 -m pytest -q tests/test_crosswalks.py`. The relation on the cross-reference pages
under `cross-references/` is separate: those pages are a tactic-grain analyst reading, while
these arrays are the technique-grain crosswalk in the data.

## Data files

One entry for each JSON file in this directory: what it holds, whether a script writes it or it
is edited by hand, and what reads or checks it.

### `attack-release.json`

The id and name of each current technique of the ATT&CK Enterprise release it names.

- Fields: `framework`, `release`, `source`, `read` (the read date) and `techniques`, an object
  that gives a technique's name by its id.
- Written by: `scripts/build_crosswalk_index.py`, run by hand on the release file
- Checked by: `scripts/check_cross_references.py` reads it and compares its release with the one
  in `review.json`. `tests/test_crosswalks.py` resolves every `attackMapping` id against it.

### `atlas-release.json`

The id and name of each technique of the ATLAS release it names.

- Fields: the same as `attack-release.json`
- Written by: `scripts/build_crosswalk_index.py`, in the same run as `attack-release.json`
- Checked by: `scripts/check_cross_references.py` reads it and compares its release with the one
  in `review.json`. `tests/test_crosswalks.py` resolves every `atlasMapping` id against it.

### `saf-mcp-release.json`

The id and name of each technique that is active in SAF-MCP at the commit it names.

- Fields: the same as `attack-release.json`. `release` is the first 12 characters of the commit.
- Written by: `scripts/build_crosswalk_index.py --saf-mcp <clone>`, run by hand
- Checked by: `scripts/check_cross_references.py` reads it, compares its release with the one in
  `review.json` and holds `saf-mcp-residue.json` to its ids. `tests/test_crosswalks.py` resolves
  every `safMcpMapping` id against it.

### `saf-mcp-residue.json`

The reasons for what the SAF-MCP crosswalk leaves on both sides.

- Fields: `unmapped`, which gives the reason for each matrix technique with no `safMcpMapping`
  entry, by its id; and `unmatched`, which gives a `reason` for each SAF-MCP technique no entry
  names, with `missing` (`yes`, `partly` or `no`) for whether the matrix may be missing it.
- Written by: no script; it is edited by hand
- Checked by: `scripts/check_cross_references.py`, which also renders `saf-mcp-residue.md` from
  it with `--fix-residue`

### `review.json`

The record of the review of each entry in the three cross-reference arrays.

- Fields: `releases`, the release of each framework the entries were reviewed against;
  `entries`, a row for each admitted entry; `withdrawn`, a row for each entry withdrawn on
  review; and `unmapped`, the ids of the techniques with no ATT&CK or ATLAS entry. A row in
  `entries` holds `technique`, `field`, `id`, `relationship`, `noteSha256` and `reviewed`; a row
  in `withdrawn` holds the same without `relationship` and `noteSha256`.
- Written by: no script; it is edited by hand, from the review
- Checked by: `scripts/check_cross_references.py`

### `technique-crosswalk.json`

The HackMyAgent checks, OASB-1 controls, AIIS signatures and DVAA scenarios of each technique,
and the reverse views.

- Fields: `schemaVersion`, `generated`, `matrix`, `inputs`, `byTechnique`, `byHmaCheck`,
  `byOasbControl`, `byAiisSignature`, `byDvaaScenario`, `byPayload`, `unjoined` and
  `notAssessed`. [The section on this file](#checks-controls-signatures-and-scenarios-per-technique)
  says how to read them.
- Written by: `scripts/build_technique_crosswalk.py`. `scripts/sync_wild_prevalence.py` and
  `scripts/pin_evidence_sources.py` render it again with that script when they write
  `matrix.json`.
- Checked by: `scripts/check_technique_crosswalk.py`

## Adding a framework

Both checks find the frameworks by the snapshots in this directory, so another one needs data
and no change to them. `<key>-release.json` puts the array `<key>Mapping` under them, the key
in camel case: `saf-mcp-release.json` gives `safMcpMapping`. Its notes open with the snapshot's
`framework` and `release`. Beside the snapshot it needs the array and its `<array>Entry`
definition in the schema, a release and rows in `review.json`, and a `<key>-residue.json`. Each
new JSON file needs an entry under [Data files](#data-files), or
`tests/test_crosswalks_readme_files.py` fails. The
STIX bundle carries an array only once `scripts/generate_stix.py` has a line that gives its
links.

## Refreshing against a newer release

`scripts/build_crosswalk_index.py` takes each release from the name of the file it reads
(`enterprise-attack-<release>.json`, `ATLAS-<release>.yaml`), or from `--attack-release` and
`--atlas-release` when the name carries none, and records the day it runs as the read date
(`--read` gives another). It holds no release or date of its own, so a refresh does not edit
it. A refresh changes these files, in one change:

1. `crosswalks/attack-release.json` and `crosswalks/atlas-release.json`: clone the two data
   repositories and run the script on the new release files, as its docstring shows. The ATLAS
   release file is `dist/v6/ATLAS-<release>.yaml`; `dist/ATLAS.yaml` is frozen at 5.6.0 and is
   not the current release. For `crosswalks/saf-mcp-release.json`, clone its repository and pass
   the clone as `--saf-mcp`, alone or beside the other two; the release is the commit the clone
   has checked out.
2. `matrix.json`: the note of every entry read against the release names the new one, and every
   mapping, and every technique on the unmapped list or the residue page, is read again against
   it. `updated` moves too: `scripts/validate_matrix.py` requires it to be no earlier than the
   day it runs whenever `matrix.json` differs from the committed copy. Every entry and the
   unmapped list are reviewed again, and `crosswalks/review.json` is rewritten from that
   review, never from `matrix.json`. For SAF-MCP, `crosswalks/saf-mcp-residue.json` is
   reviewed with them.
3. `stix/agent-threat-matrix-bundle.json`, which carries the notes and takes its `modified`
   dates from `updated`: regenerate it with `python3 scripts/generate_stix.py`.
4. `crosswalks/README.md`, which names the three catalogs' releases, and
   `crosswalks/unmapped.md`, which names the ATT&CK and ATLAS ones. The table in
   `unmapped.md` also changes when a technique gains its first mapping or loses its last.
5. `CHANGELOG.md`: an entry under "Unreleased", as `GOVERNANCE.md` requires of a normative
   change.

The tactic-grain page `cross-references/mitre-atlas-mapping.md` is read against an ATLAS release
of its own, pinned as `ATLAS_RELEASE` in `scripts/check_cross_references.py`. When the page moves
to the new ATLAS release too, the page and the pin change together, and `ATLAS_TACTICS` beside
the pin changes when that release adds, renames or retires a tactic;
`python3 scripts/check_cross_references.py` checks the page against both.

`python3 -m pytest -q tests/test_crosswalks.py` fails while a note names a release other than
the one its snapshot records, while a mapping id is absent from its snapshot, and while the
unmapped list differs from the techniques carrying neither an ATT&CK nor an ATLAS mapping.
`python3 scripts/validate_matrix.py`
fails while the STIX bundle differs from what `scripts/generate_stix.py` renders.
`python3 scripts/check_cross_references.py` fails while an entry, the unmapped list or the
releases differ from `crosswalks/review.json`, and while the SAF-MCP residue differs from
`crosswalks/saf-mcp-residue.json`.

## Checks, controls, signatures and scenarios per technique

[`technique-crosswalk.json`](technique-crosswalk.json) joins every technique in `matrix.json`
to the HackMyAgent checks and OASB-1 controls it lists, the AIIS signatures that name it, and
the DVAA scenarios that expect one of its checks. `scripts/build_technique_crosswalk.py`
renders it from `matrix.json`, `technique-ids.json`, pinned copies of the external inputs
under `vendor/` and the mapping file `mappings/hackmyagent-checks.json`; it is never edited by
hand.

Which checks cover a technique:

```sh
jq -c '.byTechnique["T-1001"].hmaChecks' crosswalks/technique-crosswalk.json
# ["MCP-011","WEBEXPOSE-001","WEBEXPOSE-002"]
```

Which techniques list a check:

```sh
jq -c '[.byHmaCheck["CRED-001"][].techniqueId]' crosswalks/technique-crosswalk.json
# ["T-3001","T-3003","T-3005","T-3006","T-5004"]
```

Which technique a check's finding names, where the mapping file states one:

```sh
jq -c '[.byHmaCheck["AGENT-CRED-001"][] | select(.relation == "primary") | .techniqueId]' crosswalks/technique-crosswalk.json
# ["T-3006"]
```

How to read it:

- `byTechnique` holds, per technique, `hmaChecks`, `oasbControls`, `aiisSignatures`,
  `dvaaScenarios` and `attackPayloads`. An AIIS entry's `basis` is `aiis-technique-id` when
  the technique is the signature's own and `aiis-related-technique-id` when the signature
  lists it as related. A DVAA entry, `basis: "expected-check"`, names the scenario and the
  `checks` it expects that the technique lists: a listed check can fire on the scenario, which
  is not a claim that the scenario validates the technique.
- `byHmaCheck`, `byOasbControl`, `byAiisSignature` and `byDvaaScenario` are the reverse views.
  Each entry names a `techniqueId` and carries `relation`. `relation: null` marks a coverage
  edge: it may be counted, but it is never the technique of a finding. A check can sit under
  several techniques, as `CRED-001` does under five, so it covers each of them and identifies
  none. A `relation` is `null` until a per-producer mapping file states one. In `byHmaCheck`,
  `mappings/hackmyagent-checks.json` states them: `primary` marks the technique of the check's
  finding and `related` a technique the mapping file lists beside it. In `byOasbControl`,
  `byAiisSignature` and `byDvaaScenario`, which have no mapping file, every `relation` is
  `null`.
- A column that is `null` was not assessed, because no source for it exists yet. `[]` was
  assessed and holds none. `notAssessed` names each `null` column and the reason; today these
  are the payload columns `attackPayloads.hackmyagent` and `attackPayloads.agentpwn`, which
  stay `null`, with `byPayload` and `unjoined.payloadsInNoTechnique`, until
  `mappings/hackmyagent-payloads.json` and `mappings/agentpwn-payloads.json` exist.
- `unjoined` lists the ids an input names that join no technique: HackMyAgent checks and
  OASB-1 controls no technique lists, and check ids a DVAA scenario expects that no technique
  lists.
- `matrix` identifies `matrix.json` and `technique-ids.json` by sha256, `inputs` names each
  pinned source with the sha256 of each vendored file, and `generated` is the latest of
  `matrix.json` `updated` and the inputs' read dates.

### The technique of each check

[`mappings/hackmyagent-checks.json`](../mappings/hackmyagent-checks.json) is written by hand.
Its `checks` object holds one entry for every id in `vendor/hackmyagent/check-ids.json`, and
each entry carries a `status`:

- `mapped`: the entry names the technique of the check's finding in `techniqueId`, and may
  list other techniques in `relatedTechniqueIds`, the two field names the vendored AIIS
  signature file uses. Each technique named lists the check in its `hmaChecks` in
  `matrix.json`.
- `no-technique`: the check was assessed and its finding names no technique. The entry gives
  the `reason` in one sentence, as the ids that report on the scanner's own run do.
- `unassessed`: no one has decided yet. Its edges in `byHmaCheck` stay `null`.

The file was seeded from the crosswalk as it stood: a check that sat under exactly one
technique is `mapped` to it, the tool status ids (`FIX-*`, `SCAN-*` and
`SEM-LLM-NOT-ANALYZED`) are `no-technique`, and every other check is `unassessed`. A seeded
`mapped` entry records where the check sat, and has not been assessed against the check
itself.

`unassessedCeiling` is the largest number of `unassessed` entries the file may hold. Lower it
in the same change that assesses an entry, so that the count does not grow again.

When a pin moves and `vendor/hackmyagent/check-ids.json` gains an id, add an entry for it;
when the list loses an id, remove its entry. `python3 scripts/check_technique_crosswalk.py`
fails, naming the id, while the two differ. It also fails while a technique id in the file is
not in `technique-ids.json`, while a `mapped` entry names a technique that does not list the
check, and while the file holds more `unassessed` entries than `unassessedCeiling`.

### Verifying and refreshing

To verify the file, run `python3 scripts/check_technique_crosswalk.py`. It renders the file
again and fails when the committed copy differs, when an id does not resolve against its own
family's vendored list (a payload id is never read as a check id), when a signature is
retired, when a pin is not an exact version or a 40-hex commit, or when a file under `vendor/`
is not listed in its `VENDOR.json`. In a git checkout, that last test leaves out the untracked
files git ignores, such as `__pycache__/` output and `.DS_Store`. On a tree with no git, a file
on disk is judged whether a `.gitignore` names it or not. A string the rendering reads that is
not valid Unicode text, such as the JSON escape `\ud800` with no pair, which UTF-8 cannot
encode, fails the check too, in a line naming the file, the string's place and the string, and
`python3 scripts/build_technique_crosswalk.py` prints the same reason on standard error and
leaves the file as it was. Such a string in an entry of `ids` in `technique-ids.json` or of
`payloadIds` in `vendor/hackmyagent/payload-ids.json` fails the check and not the build, which
does not read those entries. The check reads no network.
`python3 scripts/check_vendor_integrity.py` is the network half: it fetches each input at its
pin and exits 1 when a vendored file differs from its source, and 3 when a source cannot be
reached, which is not a pass. It exits 2 on a
usage error, which includes a Python whose `tarfile` module has no extraction filters while a
package source is pinned: it needs Python 3.12 or later, or 3.8.17, 3.9.17, 3.10.12 or 3.11.4
or later in those lines.

To refresh a pin, open `vendor/<source>/VENDOR.json`. It states the pin (`commit` for a git
source; `version` and `integrity` for the package), the date it was read, the files, and the
command that writes them: `refresh` for byte-exact copies, `generate` for files a generator
writes. Run that command at the new pin, set the pin and `read`, give each check id the pin
adds an entry in `mappings/hackmyagent-checks.json` and remove the entry of each id it drops,
run `python3 scripts/build_technique_crosswalk.py`, and commit the vendored files,
`VENDOR.json`, the mapping file and the crosswalk in one change.
