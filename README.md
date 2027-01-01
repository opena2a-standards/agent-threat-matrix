# AI Agent Threat Matrix

A structured framework for classifying, detecting, and defending against attacks on AI agent systems.

**Version 1.2** | September 2026 | [Threats Matrix](https://threats.opena2a.org) | [OpenA2A](https://opena2a.org)

## Matrix Overview

Open [`matrix.json`](matrix.json) first. It holds every tactic, technique, family and attack path, and [`scripts/validate_matrix.py`](scripts/validate_matrix.py) checks it against its schema in [`schema/`](schema/). Each technique carries these fields:

| Field | Holds |
|-------|-------|
| `id`, `name`, `description` | The technique id (such as `T-2002`), its name and what the attacker does |
| `tactic` | The tactic id, one of the rows of the table below |
| `evidenceTier` | `observed`, `validated` or `adapted`, as defined under [Evidence Standard](docs/evidence-tiers.md#evidence-standard) |
| `family` | The technique's family, the attack vector it uses: the id of its entry in the top-level `attackClasses`, such as `RAG-POISON` |
| `attackClass` | The technique's canonical attack class, such as `injection`: one of the ten classes of [`canonical-classes.json`](canonical-classes.json), the one whose `primary` array lists the technique |
| `hmaChecks`, `oasbControls` | The HackMyAgent checks that detect it and the OASB controls that defend against it |
| `dvaaValidation` | The DVAA challenge, scenario or agent that reproduces it in the lab, or `null` |
| `wildPrevalence`, `wildSampleCount` | The wild prevalence the registry serves for the technique, a percentage from 0 to 100, and its sample count, both 0 where it serves none; the top-level `wildPrevalenceSource` gives the endpoint and the date they were read. The registry computes it from its honeypot telemetry as callbacks per page visit in the technique's category: callbacks divided by page visits, as a percentage rounded to two decimals and capped at 100, and 0 where the category has no page visits. It measures engagement with a honeypot, not a production attack rate. wildSampleCount is the callbacks plus the page visits behind that wildPrevalence, a whole number the same endpoint serves with it. |
| `runtimeControls` | Optional: the runtime controls that stop it, of any product, each with the test in that product's repository that asserts the refusal and the commit it was read at ([listed here](docs/data-sources.md#runtime-controls)). A technique without the field has none recorded |
| `attackMapping`, `atlasMapping`, `safMcpMapping` | Optional: the MITRE ATT&CK, MITRE ATLAS and SAF-MCP techniques it maps to, each with its id, the SKOS relation between the two and a note ([described here](crosswalks/README.md)) |
| `dataSources` | Optional: the data sources a defender collects to see it, each with the check, signature or sensor field that uses it for this technique ([listed here](docs/data-sources.md#vocabulary)). Absent or empty means unmapped |
| `evidence` | Optional: the sources that stand behind it, each with its type, its reference and its date ([described here](docs/evidence-tiers.md#evidence-entries)) |
| `parentId` | The id of the technique a sub-technique belongs to, the part of its own id before the dot. Only a sub-technique, whose id has a dot, carries it |
| `status`, `replacedBy` | Optional: `draft`, `active` or `deprecated`, where absent means `active`, and the id of the technique that replaces it, which a deprecated technique carries and no other does |
| `version` | Optional: the semantic version of this technique's entry. Absent means 1.0.0 |

The tactics, in kill chain order:

| Tactic | Kill Chain Stage | Techniques | Description |
|--------|-----------------|------------|-------------|
| [Reconnaissance](tactics/reconnaissance.md) | 1 | 7 | Map the target agent's attack surface, capabilities, and behavioral boundaries |
| [Initial Access](tactics/initial-access.md) | 2 | 9 | Gain control over agent behavior through prompt manipulation or input exploitation |
| [Credential Harvest](tactics/credential-harvest.md) | 3 | 6 | Extract API keys, tokens, and credentials from agent context and connected services |
| [Privilege Escalation](tactics/privilege-escalation.md) | 4 | 7 | Escalate capabilities beyond declared scope or bypass authorization |
| [Lateral Movement](tactics/lateral-movement.md) | 5 | 6 | Pivot from compromised agent to connected services or other agents |
| [Persistence](tactics/persistence.md) | 6 | 7 | Establish persistent access surviving restarts and session changes |
| [Collection](tactics/collection.md) | 7 | 7 | Gather and stage data from databases, file systems, and APIs |
| [Exfiltration](tactics/exfiltration.md) | 8 | 6 | Transfer collected data out of target environment |
| [Impact](tactics/impact.md) | 9 | 6 | Modify data, deploy malicious code, or disrupt services |

**61 techniques** across 9 tactics. **40 families** grouping related techniques by attack vector. **16 techniques with real-world evidence**. **42 techniques validated in controlled lab environments**. **3 techniques adapted from traditional environments** (marked as such).

The live API at `https://api.oa2a.org/api/v1/threat-matrix` serves this matrix, and `python3 scripts/check_live_api_drift.py` compares what it serves with `matrix.json`.

## Who this is for

- **Security leaders and CISOs**: what can go wrong with an agent you ship, and how to compare one vendor's detection claim with another's.
- **IAM professionals and identity architects**: the attacks on agent credentials and on trust between agents, and the controls that answer them.
- **Platform and security engineers, and implementers**: what to collect to see each technique, and which ids and fields stay stable.
- **GRC, audit and compliance readers, and standards reviewers**: the control and evidence tier behind each technique, and how the matrix relates to existing catalogs.

[Use cases](docs/use-cases.md) gives each reader's question and where the matrix answers it.

## How to Use This Framework

### For Red Teams
Follow the kill chain stages sequentially. Use technique IDs to plan attack paths. Reference DVAA challenges for practice. The [Attack Paths](docs/attack-paths.md) page provides complete worked examples.

### For Blue Teams
Map your defenses against each tactic. Use OASB controls as a checklist. Any tactic without detection or prevention represents a gap. Focus on breaking the chain at the earliest stage.

### For Researchers
Cite techniques using their IDs (e.g., "ATM T-2001"). The catalog is extensible: contribute new techniques via pull request with evidence requirements.

### For Vendors
Map your tool's detection capabilities to ATM technique IDs. This enables customers to understand which agent-specific threats your tool covers.

## How to Cite

When referencing individual techniques:
> AI Agent Threat Matrix T-2001 (Direct Prompt Injection). OpenA2A, 2026. https://threats.opena2a.org/techniques/T-2001

When referencing the framework:
> OpenA2A. "AI Agent Threat Matrix v1.2." September 2026. https://threats.opena2a.org

The framework citation is also available in machine-readable form in [`CITATION.cff`](CITATION.cff), which does not cite individual techniques.

## Documentation

- [Overview](docs/overview.md): the matrix's purpose, and what it covers and leaves to MITRE ATLAS, the OWASP Top 10 for LLM, MITRE ATT&CK and SAFE-MCP
- [Families](docs/attack-classes.md): every family with its description and techniques, rendered from `matrix.json`
- [Cross-framework mapping](docs/cross-framework-mapping.md): what HackMyAgent, DVAA, OASB, the MITRE and OWASP mapping documents and the SAFE-MCP crosswalk provide, and how `python3 scripts/check_readme_claims.py` checks their figures
- [Attack paths](docs/attack-paths.md): complete kill chain traversals demonstrated in DVAA
- [Evidence tiers](docs/evidence-tiers.md) and [EVIDENCE_AUDIT.md](EVIDENCE_AUDIT.md): the tier definitions, the evidence standard with each tier's technique count, and every technique's tier justification
- [Schema](docs/schema.md): what `python3 scripts/validate_matrix.py` checks in `matrix.json`, `technique-ids.json` and the STIX bundle
- [Data sources](docs/data-sources.md): the data a defender collects to see each technique, the code that reads each source, and the techniques that map none
- [Use cases](docs/use-cases.md): the situations the matrix answers, the commands for each, and the catalogs that already cover networks and AI systems
- [Scripts](docs/scripts.md): what each script in `scripts/` does, the command to run it, the files it writes and whether it needs the network
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md): the repository structure, proposing techniques and families, and changes to the matrix and its checks
- [ATTRIBUTION.md](ATTRIBUTION.md): which techniques arrived through a public submission, with the contributor's credit, and which the OpenA2A project authored
- [SECURITY.md](SECURITY.md): what counts as a security report, where a private report goes, and what the reporter can expect afterwards
- Related projects: [HackMyAgent](https://github.com/opena2a-org/hackmyagent) (automated detection), [DVAA](https://github.com/opena2a-org/damn-vulnerable-ai-agent) (lab validation), [OASB](https://oasb.ai) (defensive controls) and [AI Agent Kill Chain](https://github.com/opena2a-org/ai-agent-kill-chain) (the kill chain stages)

## License

Apache-2.0. The framework is free to use, cite, and build upon.

*Maintained by OpenA2A. [GOVERNANCE.md](GOVERNANCE.md) says who decides what enters the matrix and how it changes. Contributions welcome via pull request.*
