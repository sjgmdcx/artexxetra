<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# How to use ARTEXXETRA

This file covers what the tool can do today. Each entry says how to do it and where the full steps are. The README is the detailed guide, and this file points to it rather than repeating it.

Status labels:

- **Built**: the code is in the repository and has tests or a recorded run behind it.
- **Built, not proven live**: the code works in tests, but it has not been run against a live ARTEX attack.
- **Not built**: planned, and not in the code. Do not rely on it.

No part has yet been run in a lab with ARTEX. See [STATUS.md](STATUS.md) for the latest state.

## Start the console

Status: **Built**.

```bash
scripts/build.sh
bin/artexxetra
```

Open http://127.0.0.1:8080. Without sign-in, keep it on this address. To sign people in, see [Sign in and roles](#sign-in-and-roles). Full steps: [README, Run it](../README.md#run-it) and [RUNBOOK.md](RUNBOOK.md).

To serve the console over HTTPS with one command, run `scripts/serve.sh`. It needs Docker on Linux. It works on `localhost` with a local certificate. A real domain is built but not yet proven. See [RUNBOOK, Serve over HTTPS](RUNBOOK.md#serve-over-https).

## Collect logs

Status: **Built**, each source tested by its parser tests. Live use against your own systems is not proven.

| Source | Status | Details |
| --- | --- | --- |
| Web server and application logs | Built | [Collect web logs](../README.md#collect-web-logs), [application and sign-in logs](../README.md#collect-application-and-sign-in-logs) |
| Host and outbound logs, through the host collector | Built | [Collect host and outbound logs](../README.md#collect-host-and-outbound-logs) |
| Windows machines | Built | [Windows machines](../README.md#windows-machines) |
| Logs from other machines over TLS | Built | [Send logs from other machines](../README.md#send-logs-from-other-machines) |
| DNS lookups | Built | [DNS lookups](../README.md#dns-lookups) |
| Cloud audit logs: AWS CloudTrail, Azure Activity, Google Cloud audit | Built. Azure and Google Cloud tested on made-up records only, real logs not yet checked | [Collect cloud audit logs](../README.md#collect-cloud-audit-logs) |
| Kubernetes audit logs | Built | [Collect Kubernetes audit logs](../README.md#collect-kubernetes-audit-logs) |
| Active Directory | Built | [Watch Active Directory](../README.md#watch-active-directory) |
| Microsoft 365 | Built | [Watch Microsoft 365](../README.md#watch-microsoft-365) |
| Database logs (PostgreSQL) | Built | [Collect database logs](../README.md#collect-database-logs) |
| Android device logs (ADB commands) | Built, with the `artexxetra-adb` recorder. Tested on made-up traffic only | [Collect Android device logs](../README.md#collect-android-device-logs) |
| Firewall logs | Built | [Collect firewall logs](../README.md#collect-firewall-logs) |
| Network sensor logs (Zeek, Suricata) | Built | [Collect network sensor logs](../README.md#collect-network-sensor-logs) |
| Honeypots and decoys | Built | [Honeypots](../README.md#honeypots), [Decoys](../README.md#decoys) |
| Canary cloud keys (rule **Decoy key used**, watches cloud logs for a key ID you planted) | Built, not lab-tested against a real provider | [Decoys](../README.md#decoys) |
| Decoy MCP tools (rule **Decoy tool called**, watches application logs for a tool name you planted) | Built, not lab-tested against a real client | [Decoys](../README.md#decoys) |
| Decoy self-test (`artexxetra-waf check-traps`) | Built | [Decoys and bait logins](../README.md#decoys-and-bait-logins), [Check the decoys](RUNBOOK.md#check-the-decoys) |
| Search events | Built | [Search the events](../README.md#search-the-events) |

## Detect attacks

Status: **Built**. The rules catch 5 of 7 recorded attack cases and flag 0 of 7 made-up ordinary cases (see [Measure the rules](#measure-the-rules)).

- 117 built-in rules run over every event. Alerts appear in the Attacks screen with a next step and the evidence.
- Automation posing as a browser (rule `disguised-automation`): **Built, not proven live**. Fires on rotating User-Agents with no page files or even pacing. Details: [Attacks from many addresses](../README.md#automation-posing-as-a-browser).
- Import community Sigma rules with `bin/artexxetra import-sigma`. Details: [Community rules](../README.md#community-rules-sigma).
- Tune or write rules from the console: [Write and tune rules](../README.md#write-and-tune-rules).
- Alerts link into attacks: [Linked attacks](../README.md#linked-attacks).
- Hunt across the stored events: [Hunting](../README.md#hunting), with `bin/artexxetra hunt`.
- Ask for an opinion on an alert from a model, only if `-triage-model` is set and an API key is given. Status: **Built, not proven live**. Details: [AI opinion](../README.md#ai-opinion).

## Measure the rules

Status: **Built**.

```bash
bin/artexxetra scorecard
```

The latest recorded result is in [defensive/intel/scorecard.md](../defensive/intel/scorecard.md). The recorded cases are a recording of ARTEX published by Splunk, and the ordinary traffic is made up. The set is too small to give a detection rate. Details: [Measure the rules](../README.md#measure-the-rules).

## Respond to alerts

Status: **Built**. Every response needs a person's decision, unless a rule that a person has allowed acts.

| Action | How | Details |
| --- | --- | --- |
| Block an address | Console action, or `bin/artexxetra add-blocker` | [Block a source](../README.md#block-a-source) |
| Allow a rule to block | Set by a person. `-auto-limit` caps how many blocks it may make | [Automatic response](../README.md#automatic-response) |
| Stop all automatic response | See the emergency stop | [Emergency stop](../README.md#emergency-stop) |
| Challenge instead of block | See the section | [Challenge instead of block](../README.md#challenge-instead-of-block) |
| Block through CrowdSec | Blocker setup | [CrowdSec blockers](../README.md#crowdsec-blockers) |
| Cut off a machine or account | Console action, applied by the enforcement agent | [Contain a machine or account](../README.md#contain-a-machine-or-account) |
| Revoke an identity | Identity connector, on a person's decision | [Revoke identities](../README.md#revoke-identities) |
| Web firewall in front of an application | `artexxetra-waf`, flags or refuses attacks | [Web firewall](../README.md#web-firewall) |
| Catch refused requests rewritten to get past a firewall | Rules `rewritten-request` and `unusual-charset`; body shapes need `artexxetra-waf` | [Firewall bypass rewrites](../README.md#firewall-bypass-rewrites) |
| Patch ranking | Console screen and `bin/artexxetra patches` | [Patch the urgent things first](../README.md#patch-the-urgent-things-first) |
| Check that fixes hold | `bin/artexxetra import-retests` | [Check that fixes hold](../README.md#check-that-fixes-hold) |

Notifications go to the address set with `-notify`. Test them with `bin/artexxetra test-notify`. Details: [Send alerts to people and a SIEM](../README.md#send-alerts-to-people-and-a-siem).

## Check what an attacker could reach

Status: **Built**.

- Watch exposed services: `bin/artexxetra watch-exposure` and [Watch what you expose](../README.md#watch-what-you-expose).
- Check tool servers and MCP inventories: [Take stock of your tool servers](../README.md#take-stock-of-your-tool-servers), with `bin/artexxetra scan-mcp`.
- Find attack agents running on your own machines: [Find attack agents on your own machines](../README.md#find-attack-agents-on-your-own-machines).
- Gate your own agents' tool calls: [Gate your own agents' tool calls](../README.md#gate-your-own-agents-tool-calls).
- Collect evidence from a machine an alert is about: [Collect evidence from a machine](../README.md#collect-evidence-from-a-machine).

## Start ARTEX runs from the console

Status: **Built, not proven live**. The code is tested against a stand-in ARTEX, and no run has yet been started from a live lab. It is off unless the service starts with `-artex-runs`.

The Tasks page starts a run with a name, a goal, targets and a time limit, and stops a run. Details and limits: [ARTEX, Import a run](../README.md#import-a-run), which describes the console run too.

## Replay ARTEX runs

Status: **Built, not proven live**. The import and replay code is tested, but no ARTEX run has yet been imported from a live lab.

```bash
bin/artexxetra import-run FILE
```

Details: [ARTEX, Import a run](../README.md#import-a-run) and [Replay a run](../README.md#replay-a-run).

## Threat intelligence and reports

Status: **Built**.

- Match logs against shared threat indicators, optionally from a TAXII 2.1 collection with `-taxii`: [Threat intelligence](../README.md#threat-intelligence).
- Read a threat report you paste: [Threat reports you paste](../README.md#threat-reports-you-paste), with `bin/artexxetra read-report`.
- Import indicator files: `bin/artexxetra import-intel`.
- Watch public ARTEX forks weekly, and list the ones that are new or have changed, with their changed file names, in a `Check ARTEX forks:` issue. Built, but only the GitHub API is read: no fork's code is read, run or downloaded. It covers the newest 500 forks and cannot see private forks: [Public ARTEX forks](../README.md#public-artex-forks).
- Not built: automatically adding the names from a fork to the signature pack. A person does this by hand.

## Find work for code agents

Status: **Built**. These are GitHub workflows, and they open issues and pull requests. They never run ARTEX. Details: [GitHub workflows and project board](../README.md#github-workflows-and-project-board).

## Upgrade ARTEX

Status: **Built**. The release check proposes a newer approved release as a pull request. A person must merge it. Details: [Upgrades](../README.md#upgrades).

## Sign in and roles

Status: **Built**, tested with a fake provider. Not yet tried against a real Google account. Second factors are tested with app codes; passkeys need a real device. Setup: [README, Run it](../README.md#run-it).

- Sign in with one OpenID Connect provider, set by `-oidc-issuer` and `-oidc-client-id`. Google works with its own issuer. An organisation or a fork points the same settings at its own provider.
- The flow is the authorisation code with PKCE. The state, nonce and token are checked, and a token for another client, an expired token or a forged one is refused.
- A person is added to the Users section the first time they sign in, with no roles. They see a waiting page and can do nothing until an administrator gives them a role.
- `-first-admin` names the email address made administrator the first time it signs in, only while nobody is an administrator and only with a verified email.
- Roles are named sets of policies. Groups give roles to their members. A person uses one role at a time, switched under Settings, Your account.
- Policies are fixed in the service. Each one lists what it allows: viewer, analyst, responder, operator and administrator. Anything not allowed is refused. Users, Roles, Groups and Policies are in Settings.
- Disabling a person, or removing a role, takes effect on their next request. The last enabled administrator cannot be removed or disabled.
- Second factors. A person can add a passkey (WebAuthn) or one authenticator app (six-digit codes, RFC 6238) under Your account. After the provider signs them in, a person with a second factor must give it before the console opens. Each app code works once. Five wrong codes end the sign-in.
- `-require-second-factor` makes everyone add a passkey or app before the console opens. The last factor of a person cannot be removed while it is on.
- An administrator can remove all of a person's second factors from the Users page, for someone who has lost their devices. The reset is recorded.
- Each action is recorded with the person's name, issuer, subject and role.
- Settings, Sign-in shows the provider, client ID, redirect address, host names and session length. It never shows the client secret.
- A firewall polls the block list with its own token, made with `artexxetra machine-token`. That token can read the block list and nothing else.
- Without `-oidc-issuer` there is no sign-in, and the service must listen on this machine only, as before.

## Not built


Do not rely on these yet.

- Sign in with Apple (issue 147).
- Passkeys and app codes are built and tested in code, but a real passkey on a phone or security key has not been tried yet. That is a lab run.
- The app secret is sealed with a key derived from the trail key, which is stored beside the database. Keep both together and protect the directory.
- Recovery codes. A person who loses every factor depends on an administrator to reset them.
- Organisation single sign-on by SAML. An organisation that offers only SAML would need a bridge.
- Custom policies, and roles given from a provider's group claim. Policies are fixed and groups are set by hand.
- Changing sign-in settings in the console. The Sign-in screen in Settings shows them read only; they are set with flags when the service starts.
- Approving ARTEX targets in the console. Approval requests are answered in ARTEX.
- A live view of a run while it goes. Runs appear once they stop, or when a person imports them.
- Keeping runs across a restart of the service.
- The EXXE assistant. Its screen says it is not connected and changes nothing.
- Defence agents that act on their own without a person's decision.
- Importing logs from a team chat.
- Deployment to a shared host.
- Recording ADB commands against a real phone. `artexxetra-adb` is tested with a fake ADB server on made-up traffic. Nothing has run against a real phone or the real ADB server, and no lab run has tested the device rules on a real takeover.
- Blocking or isolating a phone. The device rules only alert.
