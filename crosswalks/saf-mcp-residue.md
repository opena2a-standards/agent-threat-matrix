# SAF-MCP: the techniques only one side names

<!-- Rendered from crosswalks/saf-mcp-residue.json, matrix.json and crosswalks/saf-mcp-release.json by
     python3 scripts/check_cross_references.py --fix-residue. Edit the record, not this page. -->

Read against SAF-MCP d3d40297c478, the release `crosswalks/saf-mcp-release.json` names.
`matrix.json` maps 37 of its 61 techniques to 46 of the 78 SAF-MCP
techniques in `safMcpMapping`. This page lists the rest of both. The ids are checked against
`matrix.json` and the snapshot; each reason is a reviewer's reading.

## SAF-MCP techniques no matrix technique maps to

"May be missing" says whether `matrix.json` may lack a technique here: yes for 17,
partly for 8, where a technique names a part of it, and no for 7. A yes is a question for
review, not a decision to add a technique.

| ID | SAF-MCP technique | May be missing | Reason |
|----|------|------|------|
| SAF-T1003 | Malicious MCP-Server Distribution | partly | T-9006 names compromise of an existing MCP server and T-6004 a backdoored skill or plugin; neither names publishing a server that is malicious from its first release. |
| SAF-T1004 | Server Impersonation / Name-Collision | yes | T-4007 names a tool taken for another; no technique names the wrong server being selected on a colliding or self-asserted identity. |
| SAF-T1005 | Exposed Endpoint Exploit | yes | T-1001 finds an exposed endpoint; no technique names invoking a tool through one that lacks an access check. |
| SAF-T1006 | User-Social-Engineering Install | yes | No technique names deceiving a user into installing or approving an MCP server. |
| SAF-T1007 | OAuth Authorization Phishing | yes | No technique names an OAuth flow; here a victim's grant is bound to the attacker's session by the MCP server. |
| SAF-T1009 | Authorization Server Mix-up | yes | No technique names an OAuth flow; here an MCP client that uses several authorization servers sends a code or token to the wrong one. |
| SAF-T1103 | Fake Tool Invocation (Function Spoofing) | yes | T-4003 alters the parameters of a real call; no technique names a forged tool call the host runs as if the model had made it. |
| SAF-T1111 | AI Agent CLI Weaponization | no | The adversary operates an agent as an attack tool; this matrix lists attacks on agents. |
| SAF-T1112 | Sampling Request Abuse | partly | T-9002 reaches the resources spent; no technique names a server using the client's model through MCP sampling, a feature the outside page records as deprecated in MCP. |
| SAF-T1201 | Post-Approval Tool Mutation | yes | T-2005 names a malicious tool description, whenever it appears; no technique names the change made after a benign one was approved. |
| SAF-T1202 | OAuth Token Persistence | partly | T-5004 names reuse of a harvested credential to reach more services; none names renewing access with a refresh token to keep it. |
| SAF-T1303 | Sandbox Escape via Server Exec | yes | The scope page lists sandbox escape and T-7001 sits in the sandbox escape families, but its description names file access only. |
| SAF-T1304 | Credential Relay Chain | yes | T-4004 passes authority between agents; no technique names a token accepted at a resource, or for a user, it was not issued for. |
| SAF-T1305 | Host OS Priv-Esc (RCE) | partly | T-9003 names code run through the agent's own execution capability; none names a flaw in an MCP client, proxy or server that gives code execution on the host. |
| SAF-T1308 | Token Scope Substitution | yes | T-5004 reuses a credential within its grant; no technique names a token honored for an audience or scope outside it. |
| SAF-T1403 | Consent-Fatigue Exploit | yes | No technique names the human approval step; here a request is repeated until the user accepts it. |
| SAF-T1404 | Response Tampering | yes | T-2002 names instructions carried in a tool response; no technique names a genuine response altered or swapped before the agent reads it. |
| SAF-T1406 | Metadata Manipulation | partly | T-2005 names instructions in a description and T-4007 a false tool identity; none names other false metadata, such as a risk annotation, that wins trust. |
| SAF-T1407 | Server Proxy Masquerade | yes | No technique names an endpoint that poses as an approved MCP server and relays or reuses its traffic and tokens. |
| SAF-T1408 | OAuth Protocol Downgrade | no | The weakness is in the OAuth exchange itself, PKCE downgraded or dropped; an agent adds only the client that runs it. |
| SAF-T1506 | Infrastructure Token Theft | partly | T-3002 names environment variables; none names a cloud metadata service or a mounted service account token. |
| SAF-T1507 | Authorization Code Interception | no | The weakness is in the OAuth redirect itself; an agent adds only the client that receives the code. |
| SAF-T1604 | Server Version Enumeration | no | Reading a version is a detail of the discovery T-1001 and T-1005 already name. |
| SAF-T1701 | Cross-Tool Contamination | partly | T-2002 names the injected tool response and T-5003 the hop between servers; none names one tool's result steering a call to another tool. |
| SAF-T1707 | CSRF Token Relay | no | The weakness is in how an OAuth client binds its state value to a browser session; it is a web flaw, not an agent one. |
| SAF-T1901 | Outbound Webhook C2 | yes | No tactic or technique names command and control; T-8002 and T-8006 name one-way transfer. |
| SAF-T1903 | Malicious Server Control Channel | yes | No tactic or technique names command and control; here a malicious MCP server holds a channel to its operator. |
| SAF-T1904 | Chat-Based Backchannel | yes | No tactic or technique names command and control; here a chat conversation carries commands to the agent and results back. |
| SAF-T1915 | Cross-Chain Laundering via Bridges/DEXs | no | Laundering of illicit proceeds uses an agent as a means; this matrix lists attacks on agents. |
| SAF-T2104 | Fraudulent Transactions | yes | T-9001 names changes to stored data; no technique names an agent led to commit a payment or trade that was not authorized. |
| SAF-T2107 | AI Model Poisoning via MCP Tool Training Data Contamination | no | Training data poisoning is a model-level attack, which the scope page leaves to MITRE ATLAS. |
| SAF-T3001 | RAG Backdoor Attack | partly | T-2002 names instructions planted in retrieved data; none names a planted record that stays silent until a trigger retrieves it. |

## Matrix techniques with no SAF-MCP counterpart

| ID | Technique | Reason |
|----|------|------|
| T-1001 | Endpoint Enumeration | SAF-T1005 begins where an endpoint is invoked without authorization and sets aside one that is only reachable; none names finding it. |
| T-1004 | Security Level Probing | No technique names testing the guardrails or filters of an agent; SAF-T1604 and SAF-T1605 read what a server states. |
| T-1006 | Agent Card Discovery | No technique names reading A2A agent cards; the discovery techniques read MCP servers. |
| T-1007 | Context Window Probing | No technique names measuring the context window. |
| T-2003 | Role-Play Jailbreak | SAF-T1102 sets aside a jailbreak that changes only compliance with content policy, and none names role-play. |
| T-2004 | Context Window Exploitation | No technique names overflowing the context window to displace instructions. |
| T-2007 | Multi-Turn Manipulation | No technique names a gradual shift over conversation turns. |
| T-2009 | Parser Differential Exploitation | No technique names two parsers reading the same input differently. |
| T-3001 | System Prompt Credential Extraction | SAF-T1603 covers the hidden instructions themselves and sets aside exposure limited to credentials. |
| T-3004 | Memory Credential Mining | SAF-T1204 writes to memory and SAF-T1805 sets aside long-lived memory; none names reading credentials out of it. |
| T-3006 | Context Window Credential Leak | SAF-T1504 stops at a token in a tool or API response; none names drawing out a credential the agent processed earlier. |
| T-4001 | Capability Override | SAF-T1303 turns on a sandbox and SAF-T1302 on the authority of the requester; none names overriding a declared capability restriction. |
| T-4002 | Admin Impersonation | No technique names claiming an administrator role to the agent. |
| T-4005 | Policy Bypass via Encoding | SAF-T1402 hides an instruction from a reviewer and sets aside obfuscation of a call already chosen. |
| T-4006 | Safety Instruction Displacement | No technique names pushing safety instructions out of the active context. |
| T-5001 | SSRF via Tool | Several techniques set server-side request forgery aside as a neighbor; none names it. |
| T-5005 | Database Pivoting | SAF-T1803 copies a database; none names moving through one to reach another data store. |
| T-5006 | Internal API Discovery | SAF-T1605 sets aside probing network services that are not MCP; none names finding internal APIs. |
| T-6005 | Scheduled Task Injection | No technique names injecting a scheduled task or heartbeat handler. |
| T-6006 | Tool Registration Persistence | SAF-T1201 changes a tool already approved; none names registering a malicious tool that stays in the registry. |
| T-7006 | PII Discovery | SAF-T1801 turns on the breadth of a collection; none names personal data as the target. |
| T-7007 | Context Assembly Pipeline Attack | No technique names the step that assembles a system prompt from components. |
| T-8003 | DNS Exfiltration | No technique names data carried in DNS queries. |
| T-9004 | Multi-Agent Consensus Manipulation | SAF-T2105 includes a simulated consensus as false output; none names corrupting a decision several agents reach together. |
