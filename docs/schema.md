# Schema

[Data files](#data-files), at the end of this page, has an entry for every JSON file in the repository's root: what it holds, its fields, and the scripts and the schema that cover it. The paragraphs before it explain the fields and the rules of `matrix.json` and of the files the validator reads with it.

`matrix.json` follows `schema/threat-matrix-v1.2.schema.json` (JSON Schema 2020-12). `scripts/validate_matrix.py` checks the file against that schema and the rules the schema cannot state (ids resolve, `replacedBy` and `parentId` present exactly when required, `technique-ids.json` in sync, a `wildSampleCount` above 0 wherever `wildPrevalence` is above 0). `matrixCommit` in `technique-ids.json` is the 40-character sha of the commit whose `matrix.json` the id list indexes; the validator refuses a value of any other shape, and in a checkout that has the commit's history it also refuses a sha that names no commit or whose `matrix.json` carries different ids (a shallow checkout without that commit, a partial clone without that commit's tree or `matrix.json`, or a copy without git, gets the shape check only, and the validator's summary line says which check ran). `published-technique-ids.json` holds the ids each released version published, one block per version starting with 1.2; the validator refuses a published id that has no record in `matrix.json`, a block that lacks an id of the block before it, and a `technique-ids.json` that lacks an id of the last block. Technique ids may take the form `T-NNNN.NNN` for a sub-technique, listed flat in `techniques` with a `parentId`; `schema/consumer-readiness.json` keeps dotted ids out of the file until the listed consumers accept them. `stix/agent-threat-matrix-bundle.json` is a STIX 2.1 rendering of the matrix produced by `scripts/generate_stix.py`, with deterministic object ids; the validator fails when the committed bundle differs from a fresh rendering. Every STIX object takes its `modified` date from `updated` in `matrix.json`, so when the file's content other than `updated` differs from the committed copy the validator also requires `updated` to be no earlier than the current date. Evidence tiers are defined in `docs/evidence-tiers.md`, which the Evidence Standard table on that page, `CONTRIBUTING.md` and `EVIDENCE_AUDIT.md` quote; `scripts/check_evidence_tiers.py` reads those three pages and `README.md` and checks that each definition written there on a line of the form `| **Observed** | <definition> |` or `- **OBSERVED**: <definition>` quotes it word for word, that such a list-item definition ends on its line (the next line is a bulleted list item with text indented no further than it, or is blank and the first line after the blank lines is indented less than the text of the definition's list item, which starts after the spaces and tabs that follow the marker, or one column after the marker when those cover five or more columns), and that each of the three pages defines every tier. It reads a list item and a code block where CommonMark reads one: a line whose marker is followed by a no-break space, or is indented four or more columns past the text of the list item it is inside (past the margin when it is inside none), is not a definition and does not end one, and a code fence ends with the list item it is in.

A technique's `family` is the attack vector it uses, such as `RAG-POISON`: the id of its entry in the top-level `attackClasses`, and the validator refuses one that names no entry there. Its `attackClass` is its canonical attack class, such as `injection`: the schema admits only the ten classes of `canonical-classes.json`, and `scripts/check_canonical_classes.py` refuses a class other than the one whose `primary` array lists the technique. Until the field holding the family was named `family`, it was named `attackClass`, in every 1.0 and 1.1 file and in the 1.2 release of 2026-09-08, so the version alone does not say which of the two an `attackClass` holds: where a technique has no `family`, its `attackClass` is its family, and where it has one, its `attackClass` is its canonical class. `scripts/check_live_api_drift.py` compares both fields, the evidence tier, `dvaaValidation`, the checks and the controls of each technique the live API serves with `matrix.json`, by id; renaming a required technique field is a MAJOR step of [the version rule](../GOVERNANCE.md#the-version-rule). The entries of the top-level `attackClasses` are the families: the array keeps its name, and [the families page](attack-classes.md) lists them.

Every technique carries `wildPrevalence`, a number from 0 to 100, and `wildSampleCount`, a whole number from 0, and the file carries `wildPrevalenceSource`, the endpoint they were read from and the read date; the schema requires all three. The registry computes both from its honeypot telemetry. `wildPrevalence` is callbacks per page visit in the technique's category, as a percentage rounded to two decimals and capped at 100, and 0 where the category has no page visits; the callbacks are the canary fires in the technique's category and the payload callbacks of the payloads mapped to the technique. `wildSampleCount` is those callbacks plus those page visits. They measure engagement with a honeypot, not a production attack rate. `python3 scripts/sync_wild_prevalence.py` reads the registry endpoint `https://api.oa2a.org/api/v1/threat-matrix` once and copies its values only for a closed period: the response must name, in its top-level `wildPeriod`, the `start` and the `end` of the period the values cover, as YYYY-MM-DD dates with both days included, and the period must have ended before the read date. It writes on each technique the two values the endpoint serves for it, or 0 for both where it serves none, records the endpoint, the read date and the period bounds in `wildPrevalenceSource`, and gives each technique it writes a `wildSampleCount` above 0 for one `honeypot-telemetry` evidence entry citing that endpoint and read date, with the period bounds in its note, and the other techniques none; when it writes the file, it moves `updated` to today if it is older, renders the STIX bundle, `evidence-gaps.json`, `no-wild-observation.json` and `crosswalks/technique-crosswalk.json` again, and runs `scripts/check_technique_pages.py --fix`, which writes the Evidence lines of each technique page from the entries the file then carries, and it exits 1 when that run leaves a page line that disagrees with the file. A run that leaves the file as it is renders those files and runs that check in the same way when one of them disagrees with the file, so once a run that wrote the file and then could not render one of them, as when a vendored input of the crosswalk is absent, is run again with the same response after the cause is fixed, the tree passes `scripts/check_technique_crosswalk.py` and `scripts/check_technique_pages.py`. It never rewrites a value the file holds for a period: a response for the period `wildPrevalenceSource` gives, with the values the file holds for it, leaves the file as it is, a response that serves another `wildPrevalence` or `wildSampleCount` for a technique in that period is refused, and so is a period that starts on or before the day the held period ends. A `wildPrevalenceSource` with no period, such as the one written from a read taken before the endpoint named periods, takes the first closed period served. It writes nothing when the response names no closed period, so until the registry serves one the values already in the file stay as they are. It also writes nothing when the response does not parse or lists none of the technique ids, or when it holds a prevalence outside 0 to 100, a sample count that is not a whole number of 0 or more or is too large for a 64-bit float, or a prevalence above 0 with a sample count of 0. The validator refuses a `wildPrevalenceSource` read date that is not a calendar date or is later than the day it runs, and a period whose start or end is not a calendar date, whose start is later than its end, or whose end is not earlier than the read date. `--payload` with `--read-date` reads a saved response instead of fetching one. `--check`, alone or with those two, writes no file: it reads the response as a run without it does, refuses what that run refuses, works out on a copy of `matrix.json` in memory what that run would write, and prints one line, which also gives the age in days of the `wildPrevalenceSource` read date. It exits 0 when `matrix.json` holds the values of the closed period served, 0 with the words "no closed period served" when the response names none, 1 when a closed period is served that `matrix.json` does not hold, naming the period and the number of techniques a run would change, and 2 on any other refusal, with its reason. The two values do not set or change a technique's evidence tier.

A technique's optional `evidence` array lists the sources it rests on, each with a `type`, a `reference` and a `date` (see [Evidence entries](evidence-tiers.md#evidence-entries)). The validator refuses an entry whose reference does not resolve to a source it reads, and an entry that repeats the type, reference and date of another entry on the same technique. A `honeypot-telemetry` entry resolves when its reference is the `wildPrevalenceSource` url, its date is the read date there, and the technique's `wildSampleCount` is above 0. A `lab-reproduction` entry resolves when its reference is the permalink of a DVAA scenario page that `evidence-sources.json` pins, `<repository>/blob/<commit>/<path>`, its date is the date of the commit in that permalink, and the page names the technique's id with the technique's name as the label. It also resolves when its reference is the permalink of a DVAA challenge, `<repository>/blob/<commit>/src/challenges/index.js#L<line>`, or of a scenario page that `evidence-sources.json` pins for a technique's `dvaaValidation`, its date is the date of the commit in that permalink, and a value of the technique's `dvaaValidation` (the text between its commas, trimmed) is the challenge's id or the scenario's name. `evidence-sources.json` follows `schema/evidence-sources.schema.json`, which the validator also checks, and `python3 scripts/pin_evidence_sources.py --dvaa <clone>` writes it, with those entries, from a git clone of DVAA. No other reference resolves: the validator reads no other source, so a citation it cannot read is refused rather than taken on trust. `python3 scripts/generate_stix.py` carries each entry into the `external_references` of its technique's attack pattern, and writes and prints `evidence-gaps.json`, the sorted ids of the techniques with no evidence entry; the validator fails when that file differs from a fresh rendering, so a gap closes when an entry that resolves is added, and the list is never edited by hand. The References section of the technique's page lists each entry in one `- Evidence:` line directly under the Tactic link, with the entry's type, date, reference and note; `python3 scripts/check_technique_pages.py` fails when those lines differ from `matrix.json`, and its `--fix` writes them. When `scripts/pin_evidence_sources.py` writes `matrix.json`, it moves `updated` to today if it is older, renders the STIX bundle, `evidence-gaps.json`, `no-wild-observation.json` and `crosswalks/technique-crosswalk.json` again and then runs that `--fix`, and it exits 1 when the run leaves a page line that disagrees with the file. A run that leaves `matrix.json` as it is renders those files and runs that `--fix` in the same way when one of them disagrees with the file, so once a run that wrote the file and then could not render one of them, as when a vendored input of the crosswalk is absent, is run again after the cause is fixed, the tree passes `scripts/check_technique_crosswalk.py` and `scripts/check_technique_pages.py`.

A technique may carry three optional crosswalk arrays: `attackMapping` to MITRE ATT&CK, `atlasMapping` to MITRE ATLAS and `safMcpMapping` to SAF-MCP, the catalog of Model Context Protocol techniques formerly named SAFE-MCP. An entry has the outside technique's `id`, a `relationship`, one of `exactMatch`, `closeMatch`, `broadMatch`, `narrowMatch` and `relatedMatch`, and a `note`. The relationship reads from this matrix outward: `broadMatch` says the outside technique is the broader of the two. The schema fixes the id form of each array; [the crosswalks page](../crosswalks/README.md) names the releases, the review each entry passed and the techniques left without a counterpart.

The top-level `dataSources` is the data source vocabulary: telemetry a defender can collect to see a technique. An entry is admitted only with `readBy`, one or more citations of a tool or sensor that reads the data, each giving the tool's name, the GitHub `repository`, the 40-character `commit` sha, and the `path` and `line` of the reading code at that commit. A technique's `dataSources` lists objects, each naming a `source` from the vocabulary, the `tool` that uses it, whether that use is a `check`, a `signature` or a `sensorField` (its `kind`), and `ref`, the check id, signature id or sensor field name as the tool writes it. A technique with no such use is left unmapped. The validator refuses an entry without a citation, an empty `readBy`, and a mapping whose `tool` the source's `readBy` does not cite; it checks the shape of a citation, not the cited file. It also refuses a mapping whose `tool` is `hackmyagent` and whose `kind` is `check` when its `ref` is not one of the technique's `hmaChecks`. [Data sources](data-sources.md) lists the vocabulary, with a link to the line each entry cites, and the techniques that map no data source; `scripts/check_technique_pages.py` renders that page from `matrix.json`.

`no-wild-observation.json` lists the sorted ids of the techniques with no wild observation. One rule decides it, and the file's `description` states it: `wildSampleCount` is 0, so the registry's honeypot telemetry held no sample of the technique at the read `wildPrevalenceSource` records. The evidence tier is not read, since a technique can be `observed` in a published report and have no wild sample. The list is not `evidence-gaps.json`, which holds the techniques whose `evidence` is empty or absent. `python3 scripts/generate_stix.py` writes both files, and the validator fails when either differs from a fresh rendering, so neither is edited by hand.

A technique's optional `runtimeControls` array names the controls that stop it while the agent runs, of any product. Each entry gives the `product`, the `control` (its id or name), the GitHub `repository` of the product, the 40-character `commit` sha the test was read at, the `testPath` of the test file at that commit and the `testName` of the test in it that asserts the refusal, with an optional `note` that says what the test asserts and the setting the control needs. The validator refuses an entry without a `testPath` or any other of the six, an empty array, and an entry that repeats another on the same technique; it checks the shape of the entry and does not open the test, so an entry is added only by someone who has opened the test at that commit and read that it asserts a refusal of the act. A test that only records or scores the act, or that covers code the product does not run, does not back an entry. An entry says the control refused the act its test makes, not every form of the technique, and a technique without the field has no control recorded, which does not say that none exists. The validator's summary line counts the techniques that name one, and [Data sources](data-sources.md#runtime-controls) lists them with a link to each test. The STIX bundle does not carry the field.

## Technique fields

Every field the schema declares for a technique is named here. The paragraphs above describe `family`, `attackClass`, `wildPrevalence`, `wildSampleCount`, `evidence`, `attackMapping`, `atlasMapping`, `safMcpMapping`, `dataSources`, `runtimeControls` and `parentId`. The others are:

- `id`: the technique id, such as `T-2002`.
- `name`: the technique's name.
- `description`: what the attacker does.
- `tactic`: the id of the technique's tactic, an entry in the top-level `tactics`.
- `evidenceTier`: `observed`, `validated` or `adapted`, as defined in [Evidence tiers](evidence-tiers.md).
- `hmaChecks`: the HackMyAgent checks that detect the technique.
- `oasbControls`: the OASB controls that defend against the technique.
- `dvaaValidation`: the DVAA challenge, scenario or agent that reproduces the technique in the lab, or `null`.
- `status`: optional, one of `draft`, `active` and `deprecated`, where absent means `active`.
- `replacedBy`: the id of the technique that replaces this one, which a deprecated technique carries and no other does.
- `version`: optional, the semantic version of this technique's entry, where absent means 1.0.0.

## Tactic fields

Every field the schema declares for an entry of the top-level `tactics` is named here. The schema requires each of them and admits no other.

- `id`: the tactic id, such as `initial-access`, which a technique gives as its `tactic`.
- `name`: the tactic's name.
- `order`: the tactic's place in the kill chain, a whole number, where 1 is the first stage.
- `description`: what the attacker is after at this stage.

## Family fields

Every field the schema declares for an entry of the top-level `attackClasses`, which is a family, is named here. The schema requires each of them and admits no other.

- `id`: the family id, such as `RAG-POISON`, which a technique gives as its `family`.
- `name`: the family's name.
- `description`: the attack vector the family groups techniques by.
- `techniques`: the ids of the family's member techniques. A technique can be a member of several families, while its `family` names one.
- `hmaChecks`: the HackMyAgent checks mapped to the family, which `scripts/derive_class_checks.py` writes. They can differ from the checks its member techniques list.
- `category`: the group the family is listed under on [the families page](attack-classes.md), such as `governance` or `supply-chain`. The schema admits any string.

## Attack path fields

Every field the schema declares for an entry of the top-level `attackPaths` is named here. The schema requires each of them and admits no other. [Attack paths](attack-paths.md) writes the paths out.

- `id`: the id of the path, such as `A`.
- `name`: the path's name.
- `description`: the agents the path runs through and what the attacker does at each step, in a line.
- `techniques`: the ids of the techniques the path uses, one for each step, in the order of the steps.

## Wild prevalence source fields

Every field the schema declares for the top-level `wildPrevalenceSource` is named here. It is one object, not a list, and the schema admits no other field in it. Dates are written YYYY-MM-DD.

- `url`: the registry endpoint the `wildPrevalence` and `wildSampleCount` of every technique were read from, an `https://` address.
- `read`: the date the endpoint was read.
- `period`: optional, the closed period the values cover, absent where the response named none.

`period`, which has both fields where it is present:

- `start`: the first day of the period, included in it.
- `end`: the last day of the period, included in it, and earlier than the day the endpoint was read.

## Evidence source fields

Every field `schema/evidence-sources.schema.json` declares for `evidence-sources.json` is named here, one list for each object. An object admits no field the schema does not declare, and the schema requires every field except `challenges` and `scenarios`. A commit or a blob id is 40 hexadecimal digits in lower case, and a date is written YYYY-MM-DD.

The file itself:

- `description`: a string, for which the schema sets no other rule.
- `dvaa`: the DVAA pages that `lab-reproduction` entries cite, read from a git clone of the repository at one commit.

`dvaa`:

- `repository`: always `https://github.com/opena2a-org/damn-vulnerable-ai-agent`.
- `head`: the commit the clone was read at.
- `read`: the date the clone was read, no later than the day the validator runs.
- `pages`: the scenario pages that name a technique, with no path twice.
- `challenges`: DVAA's challenge definitions, pinned as a page is, and absent when no technique's `dvaaValidation` names a challenge the file defines at `head`.
- `scenarios`: the page of each scenario a technique's `dvaaValidation` names, with at least one entry and no path twice, and absent when no technique's `dvaaValidation` names a scenario whose page `head` holds.

An entry of `pages`, one scenario page and the techniques it names:

- `path`: the path of the page, of the form `scenarios/<name>/README.md`.
- `commit`: the last commit at or before `head` that changed the page.
- `committed`: the date of that commit as its committer recorded it, which is the date of the entries the page backs and is no later than `read`.
- `blob`: the git blob id of the page at that commit.
- `names`: the names of techniques on the page, with at least one entry.

An entry of `names`, one name of a technique on the page, in bold as `**T-NNNN (Label):**`, as the page writes it:

- `line`: the line the name is on, a whole number from 1.
- `technique`: the technique id, of the form `T-NNNN` or `T-NNNN.NNN`.
- `label`: the label, which holds no parenthesis and no line break and neither starts nor ends with white space.

`challenges`:

- `path`: always `src/challenges/index.js`.
- `commit`: the last commit at or before `head` that changed the file.
- `committed`: the date of that commit as its committer recorded it, which is the date of the entries the challenges back and is no later than `read`.
- `blob`: the git blob id of the file at that commit.
- `named`: each challenge a technique's `dvaaValidation` names, with at least one entry and no id twice.

An entry of `named`, one challenge of the file's `CHALLENGES` object, as the file defines it:

- `line`: the line of the challenge's key, a whole number from 1.
- `id`: the challenge's id, which holds no white space, single quote or backslash.
- `name`: the challenge's name, which holds no single quote, backslash or line break.

An entry of `scenarios` has the `path`, `commit`, `committed` and `blob` of an entry of `pages`, under the same rules, and no `names`.

## Consumer readiness

`schema/consumer-readiness.json` is not a JSON Schema. It is the gate on sub-technique ids: it says whether `matrix.json` may hold a dotted technique id, `T-NNNN.NNN`, and lists the consumers of technique ids that have to accept one first. `scripts/validate_matrix.py` reads it on every run and exits 1 when the file is missing or does not parse. While `subTechniques` is false or absent, the validator refuses every dotted id in `matrix.json` under its rule S7 and quotes `note` in the message; once it is true, a dotted id passes that rule. The validator reads those two keys only: it does not read `consumers`, so no script compares `subTechniques` with what the entries say, and the list is kept by hand. `tests/test_validate_matrix.py` runs the validator with the file in each state.

The file itself:

- `subTechniques`: true or false, whether `matrix.json` may hold a dotted technique id.
- `note`: a sentence on why dotted ids are refused, which the validator prints with each refusal.
- `consumers`: the consumers of technique ids that the gate waits for, one entry each.

An entry of `consumers`:

- `name`: what the consumer is.
- `location`: the repository and the file the consumer's check of a technique id is in, with the name it has there.
- `accepts`: the ids the consumer accepts, as a regular expression, with any pinned set of ids it also holds them to.
- `acceptsSubTechniques`: true or false, whether the consumer accepts a dotted id.

## Data files

One entry for each JSON file in the repository's root. "Written by" and "Checked by" name scripts in [`scripts/`](../scripts/), which [the scripts page](scripts.md) describes. "Schema" names the file in [`schema/`](../schema/) that gives the shape of the data file, where there is one.

### `matrix.json`

The matrix itself: every tactic, technique, family, attack path and data source.

- Fields: `version`, `name`, `created`, `updated`, `stixNamespace`, `tactics`, `techniques`, `attackClasses`, `attackPaths`, `dataSources` and `wildPrevalenceSource`, all required by the schema. The table under [Matrix Overview](../README.md#matrix-overview) lists the fields of a technique.
- Written by: no script writes the whole file. `scripts/sync_wild_prevalence.py` writes the wild prevalence values and their evidence entries, `scripts/pin_evidence_sources.py` the `lab-reproduction` evidence entries, and `scripts/derive_class_checks.py` the `hmaChecks` of each family.
- Checked by: `scripts/validate_matrix.py`. Most of the other checks compare another file with this one.
- Schema: `schema/threat-matrix-v1.2.schema.json`

### `technique-ids.json`

The sorted list of every technique id in `matrix.json`.

- Fields: `version`, the matrix version; `matrixCommit`, the commit whose `matrix.json` the list indexes; and `ids`.
- Written by: no script. [CONTRIBUTING.md](../CONTRIBUTING.md) says when an id is added.
- Checked by: `scripts/validate_matrix.py`
- Schema: none

### `published-technique-ids.json`

The technique ids each released version published.

- Fields: `releases`, a list of blocks, each with a `version` and its `ids`.
- Written by: no script
- Checked by: `scripts/validate_matrix.py`
- Schema: none

### `canonical-classes.json`

The ten canonical attack classes, each with the ids of the techniques that belong to it.

- Fields: `description`; `matrixVersion` and `matrixCommit`, the version and the commit of the `matrix.json` it maps; and `classes`, an object with one key per class. Each class has two lists of technique ids: `primary`, which holds each technique in exactly one class, and `secondary`, the techniques of other classes that also meet its definition.
- Written by: no script. Its `description` says it is authored and not derived.
- Checked by: `scripts/check_canonical_classes.py`
- Schema: none. The schema of `matrix.json` lists the ten class names, not the shape of this file.

### `evidence-sources.json`

The DVAA scenario pages and challenges that `lab-reproduction` evidence entries cite, each pinned at a commit.

- Fields: `description` and `dvaa`. `dvaa` holds the `repository`, the commit read (`head`), the date it was read (`read`), and the pinned `pages`, `challenges` and `scenarios`; the schema makes the last two optional. [Evidence source fields](#evidence-source-fields) names the fields of each object in it.
- Written by: `scripts/pin_evidence_sources.py`
- Checked by: `scripts/validate_matrix.py`. `scripts/pin_evidence_sources.py --check` compares it with a clone of DVAA.
- Schema: `schema/evidence-sources.schema.json`

### `evidence-gaps.json`

The sorted ids of the techniques with no evidence entry.

- Fields: `description` and `ids`
- Written by: `scripts/generate_stix.py`
- Checked by: `scripts/validate_matrix.py`
- Schema: none

### `no-wild-observation.json`

The sorted ids of the techniques whose `wildSampleCount` is 0.

- Fields: `description` and `ids`
- Written by: `scripts/generate_stix.py`
- Checked by: `scripts/validate_matrix.py`
- Schema: none

### `related-projects.json`

Figures measured in DVAA, HackMyAgent and OASB that pages of this repository state, and the title of each OASB-1 control, each with the release it was read from.

- Fields: `description`, `dvaa`, `hackmyagent` and `oasb`. Each project's object gives its release as `sourceVersion` and where the figures were read as `source`; `oasb.controlTitles` gives a control's title by its id.
- Written by: no script
- Checked by: no script checks it against the projects. `scripts/check_readme_claims.py` checks the figures stated in `README.md` and the pages it reads with it against this file, and that the DVAA agent counts by kind add up to the total. `scripts/check_technique_pages.py` checks the control titles on the technique pages against it.
- Schema: none
