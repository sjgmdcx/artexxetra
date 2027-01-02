<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Status

## Now

- Documentation set added: CLAUDE.md, PRD, ARCHITECTURE, RUNBOOK, HOWTO, REFERENCE, MANIFEST and this file.
- Nothing is deployed. No part has been run in a lab with ARTEX.
- The ARTEX pin is v0.7.2 and `scripts/check-pin.sh` passes.
- The detection scorecard reproduces: 4 of 7 recorded attack cases caught, 0 of 7 ordinary cases wrongly flagged.
- Issue 138 (SQL injection confirmation) is built as far as the code and constructed tests go: sum checks, batches of altered values and doubling delays. Not proven on a real ARTEX run.

## Next

- Lab run for certificate abuse on a real CA, with auditing of Certification Services on.
- Lab run for starting a run from the console (issue 135), tracked as a `lab-run` issue.
- Work the `defensive-backlog` issues in title order, one per pull request, as [AGENTS.md](../AGENTS.md) describes.
- A person runs the lab tests. Each one is tracked as a `lab-run` issue, parked with the `backlog` label.
- The 73 parked issues (48 lab runs, 25 features) carry the `backlog` label. Closing them waits until the project board has been checked.
- Sign-in and roles (issue 134) are merged, with a read-only Sign-in settings screen added after. Next: try Google sign-in on a real account.
- Second factors (issue 148) are built: passkeys and app codes, optional or required. Next: a real passkey on a phone or key (lab run).

## Changelog

### 2027-01-02, definition of done

- Added `docs/CHECKLIST.md`, the seven items every piece of work is checked against before the next feature: readme, architecture diagrams, docs, issue log, project backlog, child repos and clean-up. Referenced from `CLAUDE.md`, `AGENTS.md`, `README.md` and `docs/RUNBOOK.md`.
- Added `.github/PULL_REQUEST_TEMPLATE.md` with the seven items, and `scripts/check-done.sh`, run by a new `Definition of done` job in `ci.yml`. It fails when a new or removed file is missing from `docs/MANIFEST.md`, when production code changes without a `docs/STATUS.md` entry, when a component changes without a diagram or docs update, or when the pull request body neither ticks nor marks not needed each item. Tested on made-up changes in a scratch worktree. It does not check that the updates are right.
- Added the missing artifacts for the features merged today to `docs/REFERENCE.md`: the decoy self-test, decoy rules, Active Directory certificate abuse, the Android device watch and ADB recorder, and the Azure and Google Cloud readers.
- Sessions cannot edit the GitHub project board. Its Projects API is GraphQL only, and GraphQL is refused from this session.

### 2027-01-02, public ARTEX fork watch (issue 146)

- Added `fork-watch` (`defensive/cmd/fork-watch`): lists public forks of ARTEX pushed to in the last 90 days that are new or have a new commit, with the changed file names. It reads the GitHub API only. No fork is cloned, downloaded, built or run, and no file's contents are read.
- Added the weekly **Fork watch** workflow (Monday 07:23 UTC). It files a `Check ARTEX forks:` issue only when something is new or changed, and keeps its record at the end of that issue. On pull requests that change the watcher it previews the report without filing.
- Completes the watch half of feature F15. The signature pack itself is still the hand-kept list in `defensive/internal/detect/marks.go`, updated by a person from the report.
- Not built: adding fork names to the signature pack automatically. Limits: newest 500 forks by creation, at most 60 changes per report, private forks invisible. Not yet run against the live fork network.

### 2027-01-02, passkeys and second factor (issue 148)

- Added passkeys (WebAuthn, via go-webauthn) and one authenticator app per person (RFC 6238). Both are asked for after the provider signs someone in, and `-require-second-factor` makes everyone add one first.
- Sealed app secrets in a new `factors` table, checked by tests against the RFC vectors and the sign-in flow with a fake provider. Five wrong codes end the sign-in, and each code works once.
- Administrators can reset a person's factors. Every change is recorded in the trail.
- Not tried: a real passkey on a device, and Google sign-in with a second factor on a real account. See the lab-run issue.
### 2027-01-02, One-command HTTPS (F06, issue 143)

- Added `scripts/serve.sh`. It builds if needed, starts Caddy in Docker on ports 443 and 80 from `deploy/Caddyfile`, and runs the service on `127.0.0.1:8080`. Settings come from `deploy/serve.env`, which is git-ignored, with a template in `deploy/serve.env.example`.
- Tested on this machine: the Caddy config validates with the pinned image, and `scripts/serve.sh` starts. HTTPS on `localhost` returns the console and `/api/status`, port 80 redirects to HTTPS, and Ctrl+C stops the service and removes the proxy.
- Not proven: a real domain with Let's Encrypt, sign-in through HTTPS with a real provider, and Docker Desktop. These need a lab run.

### 2027-01-02, ADB command recorder

- Added `artexxetra-adb`. It stands where ADB clients connect, writes each device command as a device-log line, and passes the traffic on to the real ADB server unchanged. Text from a direct `input text` command is not written. Requests for a transport by id are refused, so they cannot bypass the log.
- Tested against a fake ADB server on made-up traffic, and the lines read back through the device log parser. The ADB wire handling follows the protocol as this session understands it. It has not been checked against the ADB source or a real `adb` client.
- Not run against a real phone or the real ADB server. No lab run yet.

### 2027-01-01, Android device watch

- Added the device log (`-device-log`, and `/intake/device`): one JSON line per ADB command, with the client's address, the device's serial and the service asked for. Typed text and file names are not kept.
- Added seven rules for a phone taken over through ADB: driving the screen at machine speed, repeated screen reads, root or protections off, messages and contacts read, installs, security settings changed, and ADB moved onto the network. Built-in rules are now 114.
- Count rules may now watch device events as well as web and application events.
- Tested on made-up commands only. Not built: a recorder that puts ADB commands into this format, and any response to a phone. No lab run yet, and the rules have not been checked against what a real takeover sends.
- ATT&CK Mobile IDs (T1516, T1513, T1636, T1476, T1453, T1404) were checked against MITRE technique pages found by web search, not in a lab.
### 2027-01-01, certificate abuse in Active Directory

- Added eight rules for Certificate Services, for ARTEX v0.7.3's certificate work. The CA's Security events are read from the domain controller log: 4882, 4885, 4887, 4890, 4891, 4896, 4899 and 4900. Built-in rules are now 107.
- The mismatch rule flags a machine account that was issued a certificate naming another DNS name. It reads only the SAN of event 4887 and does not yet read user principal names. The other seven rules fire on one event each.
- Event field names for 4887 come from a third-party rule, not from Microsoft's documentation. The ATT&CK mapping is ours. The ATT&CK names file was refreshed for T1649, T1685.001 and T1070.
- Tested on constructed events only. No certification authority and no ARTEX run. A lab run on a real CA is still needed.

### 2027-01-02, sign-in settings screen (issue 134)

- Added a read-only Sign-in screen under Settings, and `GET /api/access/sign-in` for users with the user-management permission. It never shows the client secret.

### 2026-12-30, sign-in and roles (issue 134)

- Added OpenID Connect sign-in with PKCE, checked against a fake provider. Google works with its own issuer. Organisation providers are set the same way.
- Added the Users, Roles, Groups and Policies sections, and Your account with role switching. A new person can do nothing until given a role.
- Every API route now names its permission, and a test refuses a route without one.
- Added machine tokens for firewall polling of the block list, the host-name list, and a refusal to listen beyond this machine without sign-in.
- Not yet tried against a real Google account. Apple (147) and MFA with passkeys (148) are not in this build.

### 2026-12-30

- Added the callback rule (issue 136): a server that looks up or connects to a name carried in a web request's path or query, within 60 seconds, is flagged after learning. Tested on made-up data only. No lab run, and no run against real ARTEX.
- Issue 137 (WAF bypass variants): `artexxetra-waf` now writes `bodyShape` for JSON ASCII escapes and odd multipart headers, and the rewrite rule counts a change of shape. Chunk extensions cannot be seen. Tested on constructed data only; lab run still to do.
- Issue 138: quote checks now also judge number sums (`7`, `7-`, `7-0`). Added the batch rule for several altered values in one request and the doubling-delay rule. Response time is read from the JSON web log as `elapsedMs`. Two rules added, 98 in all.
- Added starting ARTEX runs from the console (issue 135), behind `-artex-runs`. The service creates each task with Turbo off and the target gate on, adds the targets as approved scope, pauses at the time limit, and imports the run when ARTEX reports it stopped. Tested against a stand-in ARTEX only.
- Added the project documentation set and hygiene rules, as the project standard requires.
- Added `/tmp/` to `.gitignore`.
- Checked the pin, built the service and reran the scorecard before writing the runbook.

### 2027-01-01

- Added the decoy self-test, `artexxetra-waf check-traps`. It answers the decoys as the firewall does, then compares them with the application's own answers, recorded by the operator: the headers the application sends, the Server value, paths named in its answers, bait in its answers, and wording for AI agents. The checks were read from ARTEX v0.7.3 (pin 13afe83) decoy detection and rewritten here. The thresholds are ours. Tested on made-up answers only. No lab run against ARTEX.
- `make-traps` no longer suggests naming the decoys in `robots.txt` or an HTML comment, which the self-test flags.
- F23 (deception kit) now has canary cloud keys and decoy MCP tools, in one PR. **Decoy key used** (critical) watches cloud audit logs for a key ID the operator planted. **Decoy tool called** (high) watches application logs for a tool name the operator planted, which the server logs as `action: tool`. Both reuse the decoy rule code. Tested on made-up events only. Lab proof is #202.
- Not done: the sign-in POST answer is not checked, and the self-test does not crawl the application.

### 2027-01-02

- Issue 141 (F18, linked attacks): alerts now link where one step gives a host something the next step needs. A secret read, a file a server wrote, and a name or new address a server reached can each be passed to a later forged token, stolen-credential alert, shell, or metadata lookup on the same site, within 24 hours and in that order. Each link says why. The pairs are a fixed table in `defensive/internal/story`. Tested on made-up alerts only.
- Not covered: XSS then CSRF, and open redirect then SSRF. No rule reports the first step of either yet.
- Added the automation rule (issue 144, F17, `disguised-automation`): one address that changes its User-Agent across three or more browsers, asks for 10 or more pages at 5 or more paths, and also asks for no page files or paces its pages evenly, is flagged within an hour. Tested on made-up traffic only. Real-traffic proof is a `lab-run` issue. Built-in rules are now 117. The docs said 114 before this, but the code had 116 before this rule was added, so the count had drifted.
- Azure and Google Cloud activity (issue 145, F28): `-azure-log` and `-gcp-log` read Azure Activity and Google Cloud audit records, also posted to `/intake/azure` and `/intake/gcp`. They feed the existing cloud rules, with the role grant and service-account key actions added to the credential list. No rule added, so the rule count is unchanged. Tested on made-up records only. Real-cloud proof is a lab run.
