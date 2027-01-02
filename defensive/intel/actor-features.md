# Added behaviour, and what we would see

Checked against main on 2 January 2027. "Planned" means a backlog issue exists, not that we detect it.

| Added | What a defender sees | Seen in attacks? | Our cover |
| --- | --- | --- | --- |
| Proxy rotation, User-Agent rotation, paced traffic, browser TLS impersonation | One campaign spread thinly over many addresses, looking like browsers | Actors swap User-Agents (FBI) and fall back to open proxies (Wiz, via Google). The rest only shown in public builds | Partly: `spread.go` flags path sweeps and sign-in sprays from many addresses. **Gap: #61** for User-Agent rotation, paced traffic and browser TLS impersonation |
| Cloud playbooks and key abuse | Web shell, then bursts of cloud API calls | Yes: AntiFox, several actors | Built #63, AWS CloudTrail only |
| Credential theft and cracking (mimikatz, browser stealers, Responder, hydra, hashcat) | New processes on hosts, password sprays, DPAPI and browser store reads | Credential theft yes. These bundled tools only shown in public builds | Planned: #35, #37, #45. Host process detail needs checking in 3.1 |
| Web shells and encrypted implants | Web server writes a script file or starts a shell | Yes | Built: `takeover.go` flags a web server that wrote a runnable file or started a shell. Encrypted implants not covered: #39 |
| Extra backdoors and C2 (AdaptixC2, vshell, WISP, BLOODALCHEMY, ZQAgent) | Unexpected outbound connections, new services, new SSH keys | Yes, deployed alongside ARTEX rather than built in | Partly: `intrusion.go` and `audit.go` watch `authorized_keys`, `sshd_config`, startup files and systemd unit paths. Outbound C2 and the named implants not covered: #38 |
| Tunnels (chisel, ligolo-ng, frp) | Long outbound connections, new listeners | Only shown in public builds | Planned: #38 |
| New CVEs pushed into running tasks, saved exploits reused | New exploits tried soon after publication | Only shown in public builds | Planned: #49 |
| Fast rewriting after a block | New variants of a blocked request within minutes | Yes (Eye Security) | Partly #33, #40 |
| Bulk database export, ransom note written into the database | Huge reads from one account, a new table or row demanding payment | Yes (Microsoft, 23 December) | Built #65, PostgreSQL with pgAudit only |
| Credentials added to cloud apps and service principals, mailbox searches (framework not named) | Entra audit and sign-in logs, Graph activity logs | Yes (Microsoft, Storm-3429) | Built: `entralog` reads Entra sign-in logs, and `entra.go` has four rules (device code, app consent, app credential, mail forwarding). Graph activity logs and mailbox searches are not covered by a named rule |
| Android and binary analysis | Mostly offline work on your app files. Little to see | One operator | Partly: Android device watch (PR 297) exists, but its ADB command recorder is not built, so it does not yet work on a real device |

Sources: [Upwind](https://www.upwind.io/research/artex-dissecting-the-ai-pentest-agent-attackers-adopted), [Google and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks), [FBI](https://www.ic3.gov/PSA/2026/PSA261205), [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting), [Gurucul](https://gurucul.com/latest-threats/artex-leads-to-persistent-zqagent-backdoor/), [Sophos](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign), Microsoft on [agent conversations](https://www.microsoft.com/en-us/security/blog/2026/12/23/behind-the-prompts-what-agentic-attackers-own-conversations-reveal/) and [Storm-3429](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/).

## Known marks

For tripwires only. The operator or the model chooses most of these, so a miss proves nothing. The rules in `defensive/internal/detect/marks.go` flag all but the request header, so add new names there too.

| Where | Mark |
| --- | --- |
| User-Agent | `norma/`, `HexStrike-HTTP-Framework/`, `Mozilla/5.0 (Compatible Exploit)`, `artex-enrich/1.0`, `antifox-enrich/1.0`, `antifox-selfupdate`, `scopeweaver`, `artex-auth-pentest`, `Mozilla/5.0 (spa-api-recon)`, `Mozilla/5.0 (artex-recon)`, `artex-health-check` |
| Request header | `X-ARTX-KEY` |
| Files on a web server | `artex-probe-*`, `pwn*.aspx`, `artx_s5.php`, `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp` |
| Text in a request | `hexstrikeXSSTest` |
| Accounts | names containing `ArtexProbe`, `qa_probe_*` |

From [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting), [Google and Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) and [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt).

`artex-health-check` is not from a report. ARTEX's public source sends it when it checks a banned site again (`server/target_ban.go` on main, read 25 December 2026; not in v0.7.2).

The community list [dale-sapalonah/artex-threat-intel](https://github.com/dale-sapalonah/artex-threat-intel) collects many more indicators. It is one anonymous maintainer's work, so check a claim against its source before relying on it.
