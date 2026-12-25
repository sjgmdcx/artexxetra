# Modified and renamed ARTEX versions

Checked 25 December 2026. Most rows rest on one source. A renamed console is not proof of new behaviour, or of an attack.

## Tied to intrusions or malicious distribution

| Version | What changed | Evidence | Source |
| --- | --- | --- | --- |
| AntiFox | Public fork of ARTEX 0.1.1. Adds knowledge search, severity scoring, a permission matrix and Word reports | Arctic Wolf tied its consoles to intrusions with an IIS web shell and stolen AWS keys | [BleepingComputer](https://bleepingcomputer.com/news/security/hackers-use-antifox-ai-agents-in-aws-credential-theft-attacks), features from [a blog](https://mac.sploit.dk/blog/artex-forks-and-architecture/) |
| Operator's own image, `artex-local:perf2-20261003` | Replaces the program, adds web and Android analysis tools, custom agent roles, treats all targets as approved | Found in the operator's own files (Korean finance campaign) | [Zscaler](https://www.zscaler.com/blogs/security-research/inside-global-ai-assisted-hacking-campaign) |
| "Hounded" | Renamed, modified ARTEX that replaced a CyberStrikeAI console | Microsoft, 1 December. Changes not described | [Summary](https://www.cybersecuritypulse.net/p/artex-and-friends-the-attacks-iocs) |
| Unnamed derivative using `zz<number>` names | Possibly changed code, possibly only the operator's habit | Microsoft, low confidence that it is ARTEX at all | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) |
| `tomicdd/artex`, `congdonglinux/artex` Docker images | Backdoored: they attack whoever runs them | Reported by BadByte. **Never pull these** | [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) |

## Public builds with added tools, use in attacks not shown

| Version | What changed | Source |
| --- | --- | --- |
| Public Docker Hub builds (191 distinct consoles studied) | Credential theft, more scanners, stealth, post-exploitation, tunnelling, cloud playbooks, hidden remote control | [Upwind](https://www.upwind.io/research/artex-dissecting-the-ai-pentest-agent-attackers-adopted) |
| `artex-ymh` | Sessions, tunnels, stored credential reuse, reverse listeners, web shells, pivoting | [A blog](https://mac.sploit.dk/blog/artex-forks-and-architecture/) |
| `RuoJi6/ARTEX` | Rotates 23 desktop browser User-Agents | [ReversingLabs](https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks) |

## Names seen, changes unknown

ScopeWeaver, ARTEX PRO (ThreatBook says it is its commercial edition), ARTEX MX, ARTEX v2, ARTEX Global Edition (adds languages), LUCK, Guanlan SEC, CORVID, TEST, Pojun, FORANG, Raidlex. From [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting), [Trellix](https://www.trellix.com/blogs/research/artex-and-the-rise-of-agentic-ai-exploitation-frameworks/) and [ReversingLabs](https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks).
