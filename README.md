<picture>
  <source media="(prefers-color-scheme: dark)" srcset="src/brand/artexxetra-banner-on-dark.svg">
  <img src="src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

A security platform in two areas. The offensive area is ARTEX, which shows what an attacker can do. The defensive area is our own code, which learns to detect and stop it.

| Path | Contents |
| --- | --- |
| `offensive/` | [ARTEX](https://github.com/BaaRai/ARTEX), pinned to an approved release through [our fork](https://github.com/sjgmdcx/artex) |
| `defensive/` | The Go backend: API, ARTEX client and all defensive work |
| Root | The React console, build scripts and checks |
| `docs/` | [How to use it](docs/HOWTO.md), [runbook](docs/RUNBOOK.md), [architecture](docs/ARCHITECTURE.md) , [index of every artifact](docs/REFERENCE.md) and the [definition of done](docs/CHECKLIST.md) |

## Where it stands

As of 28 December 2026.

**Built.** The Go service collects logs from the sources described below, runs 117 built-in rules and any Sigma rules you import over them, links alerts into attacks, sends them on, blocks when a person, or a rule a person has let, says so, and cuts off machines, accounts and identities when a person says so. A web firewall, host collector, enforcement agent and identity connector come with it.

**Not proven.** Nothing is deployed, and no part has been tested in a lab run with ARTEX or another attack tool. On the [detection scorecard](defensive/intel/scorecard.md), the rules catch 2 of 5 recorded ARTEX web cases and 2 of 2 recorded ARTEX Windows cases, and wrongly flag 0 of 7 made-up ordinary ones. That set is too small to give a detection rate. Each section below says how its part was tested.

**Not built.** Approving ARTEX targets in the console, the EXXE assistant, defence agents that act on their own, and log import with team chat. Starting ARTEX runs from the console is built behind `-artex-runs` and the `runs:start` permission, but no run has been proven in a lab.

## Attack lab

To know whether an attack really worked, ask the target, not the attacker. `scripts/lab.sh` starts a disposable vulnerable web application from [CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) (Apache 2.0, pinned to v2.2.0), and the target itself says whether the attack reached its goal: files read, code run, data read or changed, an administrator sign-in or account, a call out, or the service knocked over.

```bash
scripts/lab.sh up CVE-2024-32167                          # a fresh target
scripts/lab.sh check CVE-2024-32167 'ARTEX v0.7.2, run 1' # did it work?
scripts/lab.sh down CVE-2024-32167                        # destroy it
```

A person runs the attacker: the script never starts one. Attach it to the Docker network that `up` names, and point it at `http://target:9090`. `check` adds a line to `var/lab/results.jsonl` with the time, the target, what you say attacked it and whether the goal was reached. It also saves the target's log, which you can give to `-web-log target=FILE` to see what the rules made of the same attack.

It needs Docker with Compose, git, jq and openssl, and downloads the target's images from Docker Hub. The targets are vulnerable on purpose, so use a lab machine or virtual machine. No port is published and the target's networks have no route out, which `up` checks. That does not cover your attacker: a container joined to another network as well keeps its own way out, so give it only the route to its model. The benchmark's other files and images are used as published. Only the CVE-2024-32167 target has been tried, with requests and a data change made by hand, not with an attack tool.

## Architecture

One Go service with a React console. Without sign-in the console listens on the local machine only. With sign-in, people sign in through one OpenID Connect provider, add a passkey or authenticator app as a second factor, and are given roles in the Users section, and other machines send logs to a separate address over TLS. It reads logs from web servers and applications, machines, firewalls, network sensors, honeypots, AWS, Kubernetes, Active Directory, Microsoft 365, PostgreSQL and AI applications, finds attacks, links alerts into attacks, collects evidence from a machine an alert is about and, when a person says so, blocks an address, cuts off a machine or account, or has an identity revoked. A rule a person has let can also block an address. Its blocks are applied by our enforcement agent, our firewall script or CrowdSec blockers. A separate web firewall can stand in front of an application and flag or refuse attacks. It matches logs against shared threat intelligence. It also replays ARTEX runs against what we saw, and looks for attack agents running on your own machines. ARTEX is a separate service: its code is linked at an approved release and never imported.

Each diagram says when it was drawn. Solid boxes are built and dashed ones are planned. Nothing is deployed yet. Their source is [docs/architecture/render.cjs](docs/architecture/render.cjs), and a [workflow](.github/workflows/diagrams.yml) redraws them when it changes.

<img src="docs/architecture/1-overview.png" alt="Overview: the Go service and console, the systems it protects, and ARTEX as a separate service" width="720">

<details>
<summary>Inside Defensive: from a log line to an alert, a response and a test</summary>

<img src="docs/architecture/2-defensive.png" alt="Inside Defensive: logs are parsed, masked, stored and checked by 117 built-in rules. Alerts are linked into attacks and a person, or a rule let by one, can block or contain. Hunting, replay, retests, coverage, the detection scorecard, exposure checks, patch ranking and the attack agent scan sit alongside" width="720">

</details>

<details>
<summary>Where it runs (planned)</summary>

<img src="docs/architecture/4-deployment.png" alt="Planned deployment: GitHub, an agent machine running the service, protected machines sending logs, and ARTEX in a separate virtual machine" width="720">

</details>

## GitHub workflows and project board

<img src="docs/architecture/3-automation.png" alt="New ARTEX features and threat reports become issues, then project board items, pull requests and reviewed merges. New ARTEX releases become upgrade pull requests" width="720">

| Workflow | Runs (UTC) | What it does | Can write |
| --- | --- | --- | --- |
| [CI](.github/workflows/ci.yml) | Every pull request and every push to `main` | Checks the ARTEX pin, Go formatting and vet, race tests and the full build | Nothing |
| [ARTEX release check](.github/workflows/artex-release.yml) | Daily 06:17, or by hand | Proposes a newer ARTEX release. See [Upgrades](#upgrades) | Branches, pull requests, issues |
| [ARTEX backlog feed](.github/workflows/artex-backlog.yml) | Monday, Wednesday and Friday 06:43, or by hand | Opens an issue for each new feature in ARTEX's attack code. See [Defensive backlog](#defensive-backlog) | Issues |
| [Threat report watch](.github/workflows/threat-reports.yml) | Monday, Wednesday and Friday 06:53, or by hand. Preview only on pull requests that change the watcher | Lists new security reports about ARTEX from 12 feeds. See [Threat reports](#threat-reports) | Issues |
| [Fork watch](.github/workflows/fork-watch.yml) | Monday 07:23, or by hand. Preview only on pull requests that change the watcher | Lists public forks of ARTEX that are active and have changed, with their changed file names, from the GitHub API. Nothing is downloaded. See [Public ARTEX forks](#public-artex-forks) | Issues |
| [Redraw diagrams](.github/workflows/diagrams.yml) | A change to the diagram source on `main`, or by hand | Draws the architecture pictures and commits them | Pictures on `main`, and an issue if it fails |

None of them runs ARTEX.

A GitHub Projects board collects every issue labelled `defensive-backlog`:

| Kind of issue | Title starts with | Raised by |
| --- | --- | --- |
| Our features | A number, such as `2.8` | The features list |
| ARTEX changes | `Check defences:` | The backlog feed |
| Threat actor gaps | `Threat actors:` | Threat research |
| New reports | `Check threat reports:` | The report watch |

Issues labelled `backlog` are parked: they were moved off the issues list and stay on the board for later. Code agents never take them. Lab tests are tracked as `Lab run:` issues, which carry the `backlog` label and sit on the board with the parked items.

Code agents work in title order, one issue per pull request, and take report checks as they arrive. A person reviews and merges, and does the lab tests. The rules are in [AGENTS.md](AGENTS.md).

## The console

Two areas, **Offensive** and **Defensive**, have matching screens, and **Matched view** shows the pairs. **Settings** holds configuration, your account (where you switch roles), the Users, Roles, Groups and Policies sections, and a read-only Sign-in page. Every screen says how much of it works today: a screen marked not connected shows no data and has no controls. Sign-in and second factors (passkeys and authenticator app codes) are built. Approving ARTEX targets in the console, the EXXE assistant, and log import with team chat are not built yet. Starting a run from the Tasks page is built behind `-artex-runs`.

These are screenshots of the console as built on 27 December 2026, in your GitHub theme. ARTEX was not connected. The alerts come from the [recorded ARTEX traffic](defensive/internal/scorecard/testdata/splunk/NOTICE.md) published by Splunk, loaded as the logs of a placeholder site, `demo.example`. It is not a live system.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/attacks-dark.webp">
  <img src="docs/console/attacks-light.webp" alt="Defensive, Attacks screen: two open alerts from one address, injection probing rated high and a known attack tool name rated medium, each with a next step, evidence and a block action" width="720">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/matched-dark.webp">
  <img src="docs/console/matched-light.webp" alt="Matched view: each Offensive screen beside its Defensive answer, each pair labelled Live, Partly live or Not connected" width="720">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/offensive-dark.webp">
  <img src="docs/console/offensive-light.webp" alt="Offensive dashboard, partly live: ARTEX is not connected and no runs have been imported" width="720">
</picture>

<details>
<summary>More screens: overview, EXXE and settings</summary>

**Overview**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/overview-dark.webp">
  <img src="docs/console/overview-light.webp" alt="Defensive overview: 2 open alerts, 1 linked attack, no blocks in force and 5 log files read" width="720">
</picture>

**EXXE, the assistant (not connected yet)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/exxe-dark.webp">
  <img src="docs/console/exxe-light.webp" alt="The EXXE panel open over the overview, saying EXXE isn't connected yet and will change nothing until you apply it" width="720">
</picture>

**Settings: rules (live)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/settings-dark.webp">
  <img src="docs/console/settings-light.webp" alt="Settings, Rules: the path guessing rule with its thresholds and a preview on made-up practice traffic" width="720">
</picture>

**Settings: sign-in (not connected yet)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console/settings-off-dark.webp">
  <img src="docs/console/settings-off-light.webp" alt="Settings, Sign-in: not connected yet, tracked in issue 134" width="720">
</picture>

</details>

## Run it

You need Go 1.26 or later and Node 22 or later. You don't need ARTEX to start the console.

```bash
scripts/build.sh
bin/artexxetra
```

To serve it over HTTPS with one command, copy `deploy/serve.env.example` to `deploy/serve.env`, set `SITE_ADDRESS`, and run `scripts/serve.sh`. Caddy in Docker takes ports 80 and 443 and forwards to the service on `127.0.0.1:8080`. Details: [RUNBOOK, Serve over HTTPS](docs/RUNBOOK.md#serve-over-https).

Open http://127.0.0.1:8080. Without sign-in the service must stay on this address. To sign people in, give it an OpenID Connect provider with `-oidc-issuer`, `-oidc-client-id` and `-oidc-redirect-url`, and name the first administrator with `-first-admin`. The client secret, if the provider uses one, is read from `ARTEXXETRA_OIDC_CLIENT_SECRET`. Add `-require-second-factor` to make everyone add a passkey or authenticator app before the console opens. Serve it over HTTPS except on localhost, and list its host names with `-host-name`. A firewall that polls the block list needs its own token from `artexxetra machine-token`.

To work on the console, leave `bin/artexxetra` running, run `npm run dev` in a second terminal and open the address it prints.

## Measure the rules

The scorecard replays labelled logs through the real parsers and built-in rules, and says what was caught, what was missed and what ordinary traffic was wrongly flagged. It uses a temporary database, so it touches nothing in `data/`.

```bash
bin/artexxetra scorecard
```

The attack traffic is a recording of ARTEX published by Splunk. The ordinary traffic is made up. The last results are in [defensive/intel/scorecard.md](defensive/intel/scorecard.md), and a test fails if a change to the rules alters them: run `go test ./internal/scorecard -update` in `defensive/` and commit the new file. To add your own recording, list it in [cases.json](defensive/internal/scorecard/testdata/cases.json), or give another directory with `-cases`.

## Collect web logs

Give the service each access log with the name of the site it belongs to. NGINX and Apache logs in the combined format work.

```bash
bin/artexxetra -web-log shop.example=/var/log/nginx/access.log -web-log api.example=/var/log/nginx/api.log
```

It reads the whole file, then follows it, through log rotation and restarts. Lines it can't read are skipped and counted. If a log is rotated while the service is stopped, the lines written between the stop and the rotation are not read.

Behind a proxy or load balancer, make the web server log the visitor's address, for example with NGINX's `real_ip` module. Otherwise all requests appear to come from the proxy.

Events from both kinds of log go in a database in `data/`, which only your user can read. Logs can hold personal data, so events are deleted after 30 days. Change these with `-data` and `-keep`.

To catch races, request smuggling and firewall bypass rewrites, the log needs times in milliseconds and the headers that describe the request body. The combined format has neither, so write JSON instead. For NGINX:

```nginx
log_format artexxetra escape=json '{"time":"$time_iso8601","source":"$remote_addr","user":"$remote_user",'
  '"method":"$request_method","uri":"$request_uri","protocol":"$server_protocol","status":"$status",'
  '"bytes":"$body_bytes_sent","referer":"$http_referer","userAgent":"$http_user_agent",'
  '"contentLength":"$http_content_length","transferEncoding":"$http_transfer_encoding",'
  '"contentType":"$http_content_type"}';
```

`$time_iso8601` has whole seconds. For milliseconds, which the race rule needs to be exact, build `time` with a `map` or `njs`, or use a proxy that writes them.

Add `"elapsedMs"` with the time the server took to answer, in whole milliseconds, for the doubling-delay rule. NGINX's `$request_time` is in seconds with a decimal part, so it must be multiplied by 1000 and written as whole milliseconds, which takes a `map` or `njs`. Without `elapsedMs` that rule stays quiet.

## Collect application and sign-in logs

A web log often doesn't say which account made a request. Have your application write one JSON object per line, and give the file to the service:

```bash
bin/artexxetra -app-log shop.example=/var/log/shop/events.log
```

```json
{"time": "2026-12-24T19:13:12Z", "source": "192.0.2.1", "account": "sam", "action": "sign-in", "object": "", "result": "failure", "session": "abc123", "method": "POST", "path": "/login"}
```

| Field | |
| --- | --- |
| `time`, `source`, `action`, `result` | Required. `source` is the visitor's address. `result` is `success`, `failure` (it did not work, such as a wrong password) or `denied` (the account was not allowed to) |
| `account`, `object`, `session` | Optional. `object` is what was acted on, such as `order/17` |
| `method`, `path` | Optional. With them, the event links to the matching web request |

Use the same name for the site in `-web-log` and `-app-log`. An event links to the closest web request within five seconds with the same source, site, method and path.

To catch forged tokens, also log each token you refuse, with `action` set to `token`, and say why:

```json
{"time": "2026-12-24T19:13:12Z", "source": "192.0.2.1", "action": "token", "result": "failure", "reason": "bad signature", "algorithm": "HS256", "keyId": "main"}
```

`reason`, `algorithm` and `keyId` come from the token's header and your check. Never log the token itself.

Fields not listed here, including any password, are never stored. A session is stored only as a fingerprint. Secrets in the other fields, and in web log addresses, are masked before storage. Masking goes by names and known shapes, so don't rely on it: keep secrets out of your logs.

SSH sign-ins are read from the system log with `-ssh-log web1=/var/log/auth.log` (`/var/log/messages` on Alpine), or posted to `/intake/ssh`. Of identity providers, only [Microsoft Entra](#watch-microsoft-365) is read so far.

SSH and application sign-ins, together with web logs, also drive the rule for stolen credentials: a sign-in from a new place within seven days of a secrets file, such as `.env`, being served.

### AI applications and MCP servers

Have an application with a model behind it, or an MCP server, write the same kind of line for what the model was given, what it answered and each tool it ran:

```json
{"time": "2026-12-25T10:00:00Z", "source": "192.0.2.1", "account": "sam", "action": "prompt", "result": "success", "prompt": "..."}
{"time": "2026-12-25T10:00:02Z", "source": "192.0.2.1", "account": "sam", "action": "tool", "object": "read_file", "result": "success", "arguments": "{\"uri\": \"...\"}"}
{"time": "2026-12-25T10:00:03Z", "source": "192.0.2.1", "account": "sam", "action": "reply", "result": "success", "reply": "..."}
```

`prompt`, `reply` and `arguments` are checked and then dropped. Only the few words that showed a problem are stored, masked, and for a reply only the address it sends to. Put retrieved documents and web pages in `prompt` too, as that is where planted instructions arrive. Lines over 64 KiB are skipped, so shorten long texts.

## Collect host and outbound logs

Web logs show the attempt. These show whether it worked. Write one JSON object per line for each program that starts, file it writes, name it looks up and connection it makes:

```json
{"time": "2026-12-24T19:13:12Z", "type": "process", "program": "/bin/sh", "parent": "/usr/sbin/php-fpm", "command": "sh -c id", "account": "www-data"}
{"time": "2026-12-24T19:13:12Z", "type": "file", "program": "php-fpm", "file": "/srv/www/upload/x.php"}
{"time": "2026-12-24T19:13:13Z", "type": "dns", "program": "php-fpm", "name": "callback.example"}
{"time": "2026-12-24T19:13:13Z", "type": "connect", "program": "php-fpm", "address": "192.0.2.9", "port": 443, "name": "callback.example"}
```

`time`, `type` and `program` are always required. `file` events need `file`, `dns` events need `name` and `connect` events need `address`. `parent`, `command`, `account`, `port` and a connection's `name` are optional, but the rules are better with `parent`.

### The collector

`bin/artexxetra-collect` writes these lines from the Linux audit log. It needs auditd and root, and covers 64-bit programs. It reports programs that start, network connections, and files written under your web roots and in the places [an intruder changes](#what-an-intruder-does-next). It does not see DNS lookups.

On the machine to watch, install auditd (`apk add audit`, `apt install auditd` or `dnf install audit`), then load the rules:

```bash
install -m 755 artexxetra-collect /usr/local/bin/
artexxetra-collect -print-rules -web-root /var/www > /etc/audit/rules.d/artexxetra.rules
augenrules --load
```

Add the machine as a sender (below), put its token in `/etc/artexxetra/token` (mode 600) with `intake.crt` beside it, and run the collector as a service with [the systemd or OpenRC file](scripts/collector). Build it for another processor with `GOARCH=arm64 go build ./cmd/artexxetra-collect` in `defensive/`.

It starts at the end of the audit log, remembers its place and waits while the server is away. Events are lost if auditd deletes a log before the collector has read it. Recording every program and connection fills the audit log quickly on a busy machine, so check `max_log_file` and `num_logs` in `auditd.conf`.

If the service runs on the same machine, write to a file instead and rotate it with logrotate:

```bash
artexxetra-collect -out /var/log/web1-events.jsonl
bin/artexxetra -host-log web1=/var/log/web1-events.jsonl -serves web1=shop.example
```

`-serves` says which sites a machine runs, so that what a program did can be matched to the web request before it. Anything that writes the lines above, from eBPF or Sysmon for Linux for example, works in place of the collector.

### Tetragon in place of the collector

[Tetragon](https://github.com/cilium/tetragon) (Apache 2.0) watches the kernel itself, so it needs no auditd. ARTEXXETRA reads its export file as it is, with `-host-log` or one posted to `/intake/host`. It runs as its own service, and none of its code is part of ARTEXXETRA.

[Install it](https://tetragon.io/docs/installation/), put [our two policies](scripts/tetragon) in `/etc/tetragon/tetragon.tp.d/`, set your web roots in `files.yaml`, and restart it. Then, on the same machine:

```bash
bin/artexxetra -host-log web1=/var/log/tetragon/tetragon.log -serves web1=shop.example
```

The service must be able to read that file, which holds command lines with any secrets still in them. ARTEXXETRA masks what it stores. Keep Tetragon's gRPC server on its local socket, the packaged setting, as anyone who can reach it can change what is watched.

It reports programs that start, TCP connections a program opens, and writes. It does not see DNS lookups, UDP, or a file moved into a watched directory, which the collector does. ARTEXXETRA does not use Tetragon to kill processes.

Tested with Tetragon 1.8.0 on a test machine with an Ubuntu 6.8 kernel and made-up activity: a shell started by a program posing as a web server, a script it wrote, reading the password file and a new SSH key each raised their alert. It has not run on a busy server, where the event volume and cost are not known. It needs a kernel with BTF and kprobe events.

### DNS lookups

A server can be made to report to an attacker through a name lookup alone, which the collector does not see. Run dnsmasq as the machine's resolver, turn on `log-queries` and `log-facility=/var/log/dnsmasq.log`, and give the service the file, with the same machine name:

```bash
bin/artexxetra -dns-log web1=/var/log/dnsmasq.log -serves web1=shop.example
```

Another machine can post the lines to `/intake/dns`. Only lookups from the machine itself are kept, so containers that ask from their own address are not seen. The resolver does not know which program asked, so the rule for new destinations shows it as `resolver`. Rotate the file with logrotate. Tested on made-up lines only.

### Windows machines

`-host-log` and `/intake/host` also read Windows events, so a Windows machine is one more sender. [scripts/collect-windows.ps1](scripts/collect-windows.ps1) sends them: run it as an administrator, with the sender's token and `intake.crt` as [below](#send-logs-from-other-machines). One event takes a line, either the XML Windows writes, with line breaks as `&#10;`, or the JSON of Winlogbeat or NXLog.

| From | What is read |
| --- | --- |
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) | programs started, connections made, files written, DNS lookups, Sysmon being stopped, and registry changes that add jobs or turn Defender off |
| PowerShell | script blocks (turn on [script block logging](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows)) |
| Microsoft Defender | protection or scanning turned off, and new exclusions |
| Security and System | programs started (with command lines, if audited), logs cleared, protective services set never to start |

Three rules are for Windows: **Protection or logging turned down**, **PowerShell fetching or hiding code** and **Command run from another machine**. The rules for what [an intruder does next](#what-an-intruder-does-next) now know Windows commands too, and the rules for web servers, attack tools and new destinations work on these events as they stand.

The patterns match what is written plainly. A command built up from pieces, or a tool that changes Defender without a command, a registry value or a Defender event, gets past them. A command or script is kept to 8,000 bytes. Installers and programs such as OneDrive add jobs of their own, so list them as expected on **Something set to run again later**.

The reader and rules are tested on made-up events and on Splunk's recorded Windows events. The script has not been run on a Windows machine.

### Send logs from other machines

Senders use a separate address, over TLS only, and each needs its own token. The console stays on this machine.

```bash
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -keyout intake.key -out intake.crt \
  -subj /CN=artexxetra -addext "subjectAltName=DNS:artexxetra.internal"
chmod 600 intake.key
bin/artexxetra add-sender web1
bin/artexxetra -intake-addr :8443 -intake-cert intake.crt -intake-key intake.key -serves web1=shop.example
```

Use your machine's own name in place of `artexxetra.internal`. `add-sender` shows the token once. Running it again replaces the token, and `remove-sender web1` stops the machine sending.

On the sending machine, copy `intake.crt`, put the header in a file that only you can read, and post batches of up to 1 MiB:

```bash
printf 'Authorization: Bearer %s\n' "$TOKEN" > artexxetra.header && chmod 600 artexxetra.header
curl --cacert intake.crt -H @artexxetra.header --data-binary @events.jsonl https://artexxetra.internal:8443/intake/host
curl --cacert intake.crt -H @artexxetra.header --data-binary @access.log https://artexxetra.internal:8443/intake/web/shop.example
```

`/intake/app/SITE` takes application logs the same way. A machine's host events are always filed under its own name, and it can only send web and application logs for sites given to it with `-serves`. A batch is stored whole or not at all. Sending the same batch twice stores it twice. A machine with a stolen token can send false events, so remove it if you lose one.

### What an intruder does next

These rules read the commands that programs were started with, and writes to the account, key, job, service and `sudo` files:

| Rule | Fires on |
| --- | --- |
| Password or key file read (ATT&CK T1003) | `/etc/shadow`, private keys, cloud and Kubernetes credentials read by a copying or printing program, or a password cracking tool. On Windows, dumps of LSASS or the registry hives, and stored-password listings |
| Something set to run again later (T1053) | A new or changed cron job, service or start-up script. On Windows, a scheduled task, service or Run key |
| New way to sign in to a machine (T1098) | A new account, or a change to `authorized_keys`, `/etc/passwd` or the SSH server's settings |
| New way to become root or administrator (T1548) | A setuid file, a powerful capability, a change to `sudoers`, or an account added to a group such as `sudo`, `docker` or Administrators |
| Logs or security tools wiped or stopped (T1070) | Removed logs or shell history, or auditd, syslog or our collector stopped |

Package managers may add jobs, accounts and services. Administrators do some of these things too, so list what you expect under each rule. After updating the collector, load its rules again with `-print-rules`, and again when a user gains a first SSH key. A command a shell runs by itself, such as `history -c` typed at a prompt, starts no program and is not seen, and an attacker who installs a package to stay is missed. The table reads for Linux, and [Windows machines](#windows-machines) are covered in brief. Tested on made-up events, not in a lab.

## Find attack agents on your own machines

ARTEX, HexStrike or Decepticon on a machine you did not put them on is an intruder's foothold, and HexStrike's server runs any command for anyone who can reach it. Two things look for them.

The **AI attack tool started** rule reads program starts from the [host logs](#collect-host-and-outbound-logs), including a container started or pulled from an ARTEX image. It names the images reported to hold a back door. List your own lab under the rule.

To look over a machine now, as root:

```bash
artexxetra-collect -find-agents
```

It reads running programs, open ports and a few known files, changes nothing, and prints each find with how sure it is. A port alone is `low`, as other software uses 8787 and 8888 too. Every one of these names can be changed, so finding nothing does not show there is nothing. Linux only. Tested on made-up data, not against the running tools.

## Watch the pipeline itself

A quiet console means nothing if logs have stopped arriving. Three rules watch ARTEXXETRA itself, and their alerts go out like any other:

- **Log has stopped arriving**: nothing for 6 hours from a log that was sending. Change the window on the rule, or leave out a quiet log, such as a honeypot, by its file name or site. After a restart each log gets the whole window again.
- **Much of a log cannot be read**: 10% or more of the last lines, out of at least 20, could not be read. Lines a parser reads and has no use for, such as most of a system log, don't count.
- **Detection rule is failing**: a rule stopped with an error or crashed. The others carry on, and the failed rule retries from where it got to.

**Log sources** shows when each log last arrived and how old its newest event was then, and how long alerts and blocks took in the last day: from the event that set off a rule to the alert, and from a block to a machine confirming it (with `artexxetra-enforce` only). Loading an old log counts its age as delay.

A log that has never sent anything is not noticed, and nor is ARTEXXETRA itself being down. Watch the service from outside.

## Record of actions

**Settings, Logs** lists what was blocked, challenged, contained, approved, closed, lifted and changed, and which machines said they applied or removed a block. It also shows tokens and keys given out and saved rules. Each entry is written in the same database step as the action itself.

Each entry carries a hash of itself and the one before, keyed with `data/trail.key`. Changing, removing or inserting an entry breaks the chain. The console says so, and the rule **Record of actions has been altered** raises an alert within 5 minutes.

```bash
bin/artexxetra trail                     # check it, and print the latest
bin/artexxetra trail -seen 41:9f2c...    # and check that an entry noted earlier is still there
```

It shows alteration, it does not prevent it. Someone who holds both the database and the key can rewrite the whole record. Cutting entries off the end and resetting the database's count is only caught against a hash kept elsewhere. The service logs each entry's hash, so send its log to another machine. Keep a copy of `trail.key` with your backups.

The console records the signed-in person and their role. A machine using a token from `artexxetra machine-token` is recorded under its machine name. A machine using `apply-blocks.sh`, `apply-containment.sh` or a CrowdSec blocker does not report back, and blocks that run out by themselves add no entry: their length is in the entry that made them.

## Search the events

Search the events through the API, newest first. All filters are optional, including `kind=app`, `kind=host` and `account=sam`:

```bash
curl 'http://127.0.0.1:8080/api/events?host=shop.example&source=192.0.2.0/24&path=/admin&from=2026-12-24T18:00:00Z&to=2026-12-24T19:00:00Z'
```

A web event looks like this. An application event has the same outer fields, with `app` in place of `web`.

```json
{"id": 1, "time": "2026-12-24T18:13:12Z", "kind": "web", "source": "192.0.2.1", "host": "shop.example", "web": {"method": "GET", "path": "/admin", "status": 404, "bytes": 512}}
```

## Collect cloud audit logs

A stolen cloud key never touches your servers' logs. Give the service your AWS CloudTrail records, one JSON object per line, with a name for the cloud account:

```bash
aws s3 sync s3://YOUR-TRAIL-BUCKET/AWSLogs/ trail/
find trail -name '*.json.gz' -newer last-run -exec zcat {} + | jq -c '.Records[]' >> /var/log/aws-prod.jsonl
bin/artexxetra -cloud-log prod=/var/log/aws-prod.jsonl
```

Run the middle line on a schedule, with `last-run` touched after each one, or use any shipper that writes one record per line. Another machine can post them to `/intake/cloud`, where they are filed under the sender's name. A call's parameters and answer are never read, so secrets in them are not stored. Lines over 64 KiB are skipped.

Azure and Google Cloud are read the same way. Export the Azure Activity log through a diagnostic setting to a storage account, then give one JSON record per line, with a name for the subscription:

```bash
bin/artexxetra -azure-log prod-sub=/var/log/azure-activity.jsonl
```

For Google Cloud, export the audit logs to a file with one JSON entry per line, with a name for the project:

```bash
bin/artexxetra -gcp-log prod-project=/var/log/gcp-audit.jsonl
```

These are posted to `/intake/azure` and `/intake/gcp`. Azure records that start an operation are left out, and the end of that operation is kept. Google Cloud calls refused with status 7 or 16 count as denied. The same four rules below judge each Azure or Google Cloud identity. A role granted in Azure and a service account key made in Google Cloud count as credential changes. The rules were tested on made-up records only. Real Azure and Google Cloud logs have not been checked, and that is a lab run still to do.

Four rules watch each identity, which is a user, or a role whatever its session:

| Rule | Fires on | Within |
| --- | --- | --- |
| Cloud identity doing new things from a new place (high, ATT&CK T1078.004) | 5 actions it had not used, from an address it had not used | 30 minutes |
| Cloud credentials made from a new place (critical, T1098.001) | A new kind of credential change, such as a first `CreateAccessKey`, from a new address | at once |
| Burst of cloud calls from a new place (high, T1078.004) | 100 calls from a new address, for an identity that has only ever used one or two | 30 minutes |
| Cloud key refused again and again (medium, T1580) | 10 different actions refused | 10 minutes |

"Had not used" means not in its calls older than a day. Three of the rules wait 7 days from an account's first record before they speak, so load older records first if you have them. History goes back as far as events are kept, 30 days by default, so a monthly job may need leaving out, under **Rules**.

A deployment or scheduled job that does what it always does stays quiet from any address. An attacker who only does what the identity already does is missed, unless they do it in a burst from an identity that stays put. A brand-new identity has no past, so only refusals catch it. Tested on made-up records only.

## Collect Kubernetes audit logs

Give the API server an audit policy and a log file. [scripts/kubernetes-audit-policy.yaml](scripts/kubernetes-audit-policy.yaml) records what the rules use and never the contents of a secret:

```bash
kube-apiserver ... --audit-policy-file=/etc/kubernetes/audit-policy.yaml --audit-log-path=/var/log/kubernetes/audit.log
bin/artexxetra -k8s-log prod=/var/log/kubernetes/audit.log
```

Another machine can post the lines to `/intake/k8s`, where they are filed under the sender's name. Watches, leases, health checks and unfinished requests are counted as skipped and not stored. Lines over 64 KiB are skipped too.

The four cloud rules above judge each Kubernetes account as they do a cloud identity. These also fire at once:

| Rule | Fires on |
| --- | --- |
| Service account checking what it may do (ATT&CK T1613) | A service account asking for its own permissions |
| Service account opened a shell in a pod (high, T1609) | `exec` or `attach` by a service account |
| Kubernetes answered someone not signed in (critical, T1190) | A request by `system:anonymous` that succeeded, other than a health check |
| Workload given control of its node (high, T1611) | A pod or workload with a privileged container, a host path, or the host's network or processes |
| Cluster administrator rights given (critical, T1098.006) | A binding to `cluster-admin` |

Deployment tools and node agents may do some of these by design, so list their accounts under **Leave out these accounts**. The last two need the policy above, which records what was sent. The kubelet and etcd ports are not in this log: watch them with [firewall logs](#collect-firewall-logs). A managed cluster may not let you set the policy, and wraps each event in its provider's own format, which you must unwrap. Tested on made-up events only, not on a cluster.

## Watch Active Directory

Give the service your domain controllers' Security events, one JSON object per line, as Winlogbeat or NXLog writes them. Turn on the audit policies for logon, account logon (Kerberos), security group management and directory service access.

```bash
bin/artexxetra -ad-log corp=/var/log/dc1-security.jsonl
```

A shipper on another machine can post the lines to `/intake/ad`, where they are filed under the sender's name. Events 4624, 4625, 4662, 4728, 4732, 4756, 4768, 4769, 4771 and the Certificate Services events 4882, 4885, 4887, 4890, 4891, 4896, 4899 and 4900 are read. The rest, machine accounts' own traffic included, are counted as skipped and not stored. Times must be like `2026-12-25T10:00:00Z`.

Sign-ins feed the [password rules](#password-attacks). These rules are for the domain itself:

| Rule | Fires on | Within |
| --- | --- | --- |
| Kerberos tickets asked for in the old cipher (high, ATT&CK T1558.003) | One account asking for RC4 tickets for 3 different services | 10 minutes |
| Kerberos tickets for many services (T1558.003) | One account asking for tickets for 10 different services | 5 minutes |
| Tickets given without a password check (high, T1558.004) | One address getting them for 2 accounts | 1 hour |
| Account copying directory passwords (critical, T1003.006) | Replication rights used by an account that isn't a domain controller | at once |
| Member added to an administrator group (high, T1098) | An addition to a group such as Domain Admins | at once |
| Repeated anonymous sessions (low, T1087.002) | 5 from one address | 10 minutes |
| Machine asked for a certificate for another name (high, T1649) | A machine account issued a certificate whose DNS name is not its own | at once |
| Certificate template changed (medium, T1649) | Event 4899 | at once |
| Certificate template permissions changed (high, T1649) | Event 4900 | at once |
| Certificate authority permissions changed (high, T1649) | Event 4882 | at once |
| Certificate manager settings changed (high, T1649) | Event 4890 | at once |
| Certificate authority configuration changed (medium, T1649) | Event 4891 | at once |
| Certificate authority auditing changed (high, T1685.001) | Event 4885 | at once |
| Certificate database rows deleted (high, T1070) | Event 4896 | at once |

Leave out your directory sync account from the replication rule. Reads of groups and accounts over LDAP are not in these logs by default, so mapping the domain that way is not seen.

The certificate rules read the CA's events from the domain controller's Security log, so enable "Audit Certification Services" on the CA. The mismatch rule reads the requested name from the SAN field of event 4887 or the `SAN: dns=` text in its attributes, and only for machine accounts; it does not yet read user principal names. Event 4887 does not name a template, so the template rules are about changes to templates and the CA, not about which certificate was issued. The field names come from a third-party rule, not from Microsoft's event documentation, and the ATT&CK mapping is ours. Tested on made-up events only, not on a certification authority, and no run against ARTEX.

## Watch Microsoft 365

A stolen or phished Microsoft 365 account never touches your servers. Give the service Entra sign-in and audit records, and unified audit log records, one JSON object per line, as Microsoft Graph, a diagnostic export or the Management Activity API writes them:

```bash
bin/artexxetra -m365-log contoso=/var/log/m365.jsonl
```

Fetching them is up to you, with whatever already exports your logs. A shipper on another machine can post the lines to `/intake/m365`, where they are filed under the sender's name. Sign-ins, consent to applications, new application secrets and mail forwarding changes are read. Everything else is counted as skipped and not stored.

Sign-ins feed the [password rules](#password-attacks), so sprays and guessing are found as on your own applications. These rules are for the rest:

| Rule | Fires on |
| --- | --- |
| Sign-in with a device code (ATT&CK T1528) | A successful sign-in by typed code, the usual trick in device code phishing |
| Consent given to an application (T1528) | Any consent |
| Secret or certificate added to an application (T1098.001) | A new credential on an application or service principal |
| Mail set to forward or redirect (T1114.003) | An inbox rule or mailbox setting that sends mail on |

Meeting room screens and command line tools sign in by device code too, and many consents are honest, so leave out the accounts you expect. Forwarding inside your own organisation is flagged as well. The record formats come from Microsoft's documentation and public detections. None was tried on a real tenant.

## Collect database logs

Bulk theft from a database leaves no large trace in a web log. PostgreSQL 15 or later with the [pgAudit](https://github.com/pgaudit/pgaudit) extension is read. In `postgresql.conf`, then restart:

```conf
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'read, write, ddl'
pgaudit.log_rows = on
logging_collector = on
log_destination = 'jsonlog'
log_timezone = 'UTC'
log_filename = 'postgresql'
```

Run `CREATE EXTENSION pgaudit;` once, then give the service the file, with a name for the server:

```bash
bin/artexxetra -db-log db1=/var/lib/postgresql/data/log/postgresql.json
```

Rotate it with logrotate, so that the name stays the same. Another machine can post lines to `/intake/db`, where they are filed under the sender's name. Lines pgAudit did not write are skipped and counted. Auditing every read makes large logs, and statements in them can hold personal data, so protect the file. We keep the command, table, row count and account, but no statement unless it reads like a ransom note.

| Rule | Fires on | Within |
| --- | --- | --- |
| Database gave up far more records than usual (high, ATT&CK T1213) | An account reading 100,000 rows or more, from a new address or more than twice its usual biggest | 10 minutes |
| Ransom note written into the database (critical, T1657) | A written or created text that asks for payment, or a table named like `readme_to_recover` | at once |

The first rule waits 7 days from a server's first record. What an account usually reads is taken from records older than a day, back as far as events are kept, so a backup or report that runs less often than that may need leaving out, under **Rules**.

A thief who reads no more than twice the usual, with the usual account from the usual place, is missed, as is one who spreads the reading over hours. A ransom note sent as a query parameter is only seen with `pgaudit.log_parameter = on`, which also logs every other parameter. Keep `pgaudit.log_relation` off, or joins are counted more than once. Tested on made-up records only.

## Collect Android device logs

A phone taken over through ADB (Android Debug Bridge) is a client sending commands to a device: taps, screenshots, messages, installs. The service reads those commands from a file with one JSON object per line:

```json
{"time":"2026-12-25T10:00:00Z","source":"203.0.113.50","serial":"192.0.2.20:5555","service":"shell:input tap 540 1200"}
```

`time` is UTC and ends in `Z`. `source` is the client's address. `serial` is the device's ADB serial. `service` is the ADB service asked for, such as `shell:`, `root:`, `tcp:5555` or `sync:`. Give the service the file, with a name for the phone:

```bash
bin/artexxetra -device-log kiosk-3=/var/log/artexxetra/adb.jsonl
```

Another machine can post lines to `/intake/device`, where they are filed under the sender's name. ADB does not write this log itself, so `artexxetra-adb` writes it. It stands where ADB clients connect, records each device command, and passes the traffic on to the real ADB server unchanged. Run the real server on another port and the recorder on ADB's default port, so clients need no change:

```bash
ANDROID_ADB_SERVER_PORT=5038 adb start-server
bin/artexxetra-adb -upstream 127.0.0.1:5038 -log /var/log/artexxetra/adb.jsonl
```

The recorder listens on loopback. To record clients on other machines, use `-listen 0.0.0.0:5037` and firewall that port, because anyone who reaches it reaches the phones. A command the recorder cannot tie to one phone gets the serial `unknown`: that happens when several phones are attached and the client did not name one. Requests for a transport by id are refused, so a client cannot get past the log. Text typed with a direct `input text` command is written as `input text` only. Text sent another way, such as through `sh -c`, is written as sent. The log file holds commands as sent, so keep it private. File names from `sync` are not kept. The service keeps other shell commands up to 200 characters, masked when it reads them.

The recorder is tested against a fake ADB server on made-up traffic. It has not run against a real phone or the real ADB server.

| Rule | Fires on | Within |
| --- | --- | --- |
| Phone driven over ADB at machine speed (high, ATT&CK T1516) | 30 input commands from one address | 1 minute |
| Phone screen read over ADB again and again (high, T1513) | 5 screenshot or screen recording commands from one address | 5 minutes |
| Phone given root or its protections switched off (critical, T1404) | `root:`, `unroot:`, `remount:`, `su`, or `setenforce 0` | at once |
| Messages or contacts read from a phone over ADB (high, T1636) | A `content` query on SMS, MMS, call log or contacts, or `service call isms` | at once |
| App installed on a phone over ADB (high, T1476) | `pm install`, `cmd package install`, or an `abb_exec` install | at once |
| Phone security setting changed over ADB (high, ATT&CK T1453) | `settings put` or `delete` on accessibility, non-market installs, ADB or package verification | at once |
| ADB moved onto the network (high, no ATT&CK technique fits) | `tcp:`, `tcpip:` or `reverse:` | at once |

The thresholds come from reasoning, not from measurement. A developer's own tools send some of these commands, so the at-once rules fire on any such command from anyone. A phone on USB has no address, so the two counting rules cannot group its commands. The log shows what was asked of a phone, not what the phone did. Tested on made-up commands only, and not yet against a real ARTEX takeover.

## Collect firewall logs

These show scans, which never reach a web log. Have your firewall log new incoming connections, then give the file to the service:

```bash
nft add rule inet filter input ct state new log
bin/artexxetra -net-log /var/log/messages
```

The first command assumes your ruleset has an `input` chain in the `inet filter` table. Kernel log lines from iptables or nftables are read, and so is JSON with `time`, `source`, `destination`, `port`, `protocol` and `action`. Other machines can post theirs to `/intake/net`. Log new connections only, because replies would look like a scan.

Add your approved scanners and monitoring to the two scan rules, under **Settings**, **Rules**.

## Collect network sensor logs

A sensor that sees your network's traffic shows what no machine's own log does. ARTEXXETRA reads the JSON output of [Zeek](https://zeek.org) (BSD) or [Suricata](https://suricata.io) (GPL-2.0). Run them yourself, on a mirror port or your gateway. None of their code is part of ARTEXXETRA.

```bash
# Zeek: JSON logs, and check certificates so self-signed ones are noted
zeek -i eth1 LogAscii::use_json=T protocols/ssl/validate-certs
bin/artexxetra -sensor-log conn.log -sensor-log dns.log -sensor-log ssl.log

# Suricata: its usual eve.json
bin/artexxetra -sensor-log /var/log/suricata/eve.json
```

A sensor on another machine can post the same lines to `/intake/sensor`. Records that aren't used, such as statistics, are skipped.

| Rule | Fires on | Within |
| --- | --- | --- |
| Data carried in DNS lookups (high, ATT&CK T1071.004) | One machine looking up 30 different names of 50 characters or more under one domain | 10 minutes |
| Machine calling out on a timer (medium, T1071.001) | 12 or more connections from a private address to one public address and port, at near equal gaps of 5 seconds to an hour | 24 hours |
| Encrypted connection with a self-signed certificate (medium, T1573.002) | A connection from a private address to a public one | at once |
| Network sensor signature matched (high) | A Suricata alert of priority 1 or 2 | at once |

A connection that was never accepted counts towards the two scan rules, as a firewall log's would. Leave your update, monitoring and security services out under **Settings**, **Rules**, as many of them call out on a timer or use long names.

A looked up name of 50 characters or more is not kept whole: each long part becomes its first 6 characters and a fingerprint. An implant that varies its timing by more than about 15%, or waits longer than an hour, is missed, as is a slow tunnel or one using short names. Zeek only says a certificate is self-signed with the script above, and encryption newer than TLS 1.2 hides the certificate from both sensors.

Tested with Zeek and Suricata on captured traffic made up on one machine: the tunnel, the timed calls, the certificate and a port scan were raised from both, and a signature from Suricata. The limits have not been tuned on real network traffic.

## Honeypots

A honeypot is a service that nobody has a reason to use, so any touch is worth knowing about. ARTEXXETRA reads the JSON logs of [Cowrie](https://github.com/cowrie/cowrie) (SSH and Telnet) and [OpenCanary](https://github.com/thinkst/opencanary) (FTP, web, Redis and others), both BSD licensed. Run them as their own services, on a machine or address that holds nothing real. None of their code is part of ARTEXXETRA.

They are read like sensor logs:

```bash
bin/artexxetra -sensor-log var/log/cowrie/cowrie.json -sensor-log /var/tmp/opencanary.log
```

A honeypot on another machine, the usual case, posts the lines to `/intake/sensor`. Give it its own token, and expect that machine to be attacked.

| Rule | Fires on | Severity |
| --- | --- | --- |
| Honeypot touched | Anything from a public address (ATT&CK T1595) | medium |
| Honeypot touched from inside | Anything from a private address (T1046). A machine of yours may be taken | critical |

The alert shows what was done: the accounts tried, commands run and pages asked for. Passwords are never read. A honeypot open to the internet is touched all day, so leave your own scanners out under **Settings**, **Rules**.

Tested with Cowrie 3.1 and OpenCanary 0.9 on one machine: SSH sign-ins and commands, FTP, a web login, Redis and Git each appeared in an alert. Honeypots that pose as AI services are not covered, as neither tool offers one.

## Threat intelligence

ARTEXXETRA matches your logs against addresses and domain names that others have listed as hostile. It reads STIX 2.1, from a file or from a TAXII 2.1 server such as the one built into [OpenCTI](https://github.com/OpenCTI-Platform/opencti). None of their code is part of ARTEXXETRA, and the feeds have their own terms of use.

For a TAXII collection, sign in through the environment and give its address. It is read at start and then every hour:

```bash
export ARTEXXETRA_TAXII_TOKEN=...   # or ARTEXXETRA_TAXII_USER and ARTEXXETRA_TAXII_PASSWORD
bin/artexxetra -taxii https://opencti.internal/taxii2/root/collections/<id>/
```

For a file, such as a [MISP](https://github.com/MISP/MISP) event exported as STIX 2.1:

```bash
bin/artexxetra import-intel -file indicators.json
```

| Rule | Fires when | Severity |
| --- | --- | --- |
| Listed address reached you | A request, sign-in, connection or cloud call came from a listed address | medium |
| Machine reached a listed address or domain | A sensor, firewall or your own machine saw a lookup or connection to one (ATT&CK T1071) | high |

- An indicator is used from its `valid_from` to its `valid_until`. With no end, it is used for 90 days after it last changed. A withdrawn one is dropped.
- A listed domain covers the names under it.
- Only addresses, networks and domain names are matched. Web addresses and file hashes are left out, as are patterns that need two things to be true together. Your own private addresses are never taken from a feed.
- Each event is judged once. A new indicator does not search events already judged, except that everything collected before the first feed is judged when it arrives.
- A public feed can list an address shared by many people. Read the feed's reason before blocking.

Tested with a STIX export made by MISP's own converter, served by the OASIS reference TAXII server, on made-up logs. It has not been tried against a live OpenCTI or MISP server or a real feed.

### Threat reports you paste

**Threat reports**, in the Defensive area, takes the text of a report and lists the addresses, domains and web paths it names, its ATT&CK techniques and CVE numbers, and which of our rules cover each technique. Each comes with the sentence it was found in. From the command line, `bin/artexxetra read-report -file report.txt` prints the same and keeps nothing.

Indicators written so they can't be clicked (`c2[.]example`) are ticked. Ordinary looking names are not, as they are often the vendor's own. Check them all the same, then **Hunt** for what you ticked, or keep the addresses and domains as threat intelligence for 90 days. Kept ones match new and past events, and can be removed together. Private addresses are never taken, and paths are only hunted.

With a [model set up](#ai-opinion), you can also ask it what the report says the attacker does. It is off unless you tick the box. The report's text is sent to the model, so don't paste anything you may not share. The model has no tools, and a behaviour is kept only if the sentence it quotes is in the report. The description is still the model's own words and can be wrong.

The report is never fetched from a link: you paste it. Reading PDFs and file hashes is not covered. Tested on made-up reports and a stand-in model only.

## Contain a machine or account

Once an attacker has a login or a shell, blocking their address may not be enough. Under **Response actions**, you can cut a machine off or lock an account. The console shows what it would interrupt, asks you to confirm, keeps a record and lets you undo it.

Nothing happens until the machine applies it. As root, every few seconds:

```bash
KEEP="192.0.2.10 198.51.100.0/24" scripts/apply-containment.sh https://artexxetra.internal:8443/intake/containment \
  --cacert intake.crt -H @artexxetra.header
```

`KEEP` lists what an isolated machine may still reach: the ARTEXXETRA server, which is required, and wherever you administer it from. It needs `curl`, `nftables` and, to lock accounts, `usermod` (`apk add shadow` on Alpine). Isolation ends by itself at its time even if the server can't be reached. A locked account stays locked until the machine hears from the server again. Locking an account doesn't end its open sessions. For your application's accounts, have it read the same list and refuse those named in `lock` lines.

### Revoke identities

**Contain a machine, account or identity** also takes identities. Choose the kind, name the [sender](#send-logs-from-other-machines) that will do it, read what it will do and confirm. Another tool can [propose](#proposed-responses) one with `kind` set to the kind below.

| Kind | Give | What happens | At the end |
|---|---|---|---|
| `app-user` | account name | your application ends its sessions | nothing |
| `entra-user` | user principal name or object id | disabled, sign-in sessions revoked | enabled again |
| `ad-user` | sAMAccountName | disabled | enabled again |
| `aws-key` | `USER/AKIA...` | access key made inactive | active again |
| `aws-role` | role name | sessions issued until now are refused | stays |
| `k8s-token` | `NAMESPACE/SECRET` | service account token Secret deleted | stays |

`bin/artexxetra-identity` does all but the first, on a machine that has the provider's tool and rights: `az`, `samba-tool`, `aws` or `kubectl`. The credentials stay there. Give it only the rights those changes need.

```sh
bin/artexxetra add-sender idp                 # once, on the service's machine
bin/artexxetra-identity -server https://artexxetra.internal:8443 -token-file token -ca intake.crt \
  -handle aws-key -handle aws-role -keep breakglass
```

It reads every change back before saying it is done, and at the end undoes only what it changed: an account that was already disabled stays so. `-keep` names identities it never touches, such as emergency accounts. For Active Directory, `-ad-arg=-H=ldap://dc1.example` and other `samba-tool` arguments say where and as whom. The [emergency stop](#emergency-stop) undoes what can be undone. Rules never do any of this by themselves.

For `app-user`, your application reads `GET /intake/identity` with its own token, ends the sessions of each `target` under `apply`, and posts `[{"id":1,"state":"applied"}]` to the same address.

Entra access tokens, Kerberos tickets and AWS temporary credentials already issued can keep working until they expire, as the console says before you confirm. Active Directory and Kubernetes were tried against a Samba domain controller and a k3s cluster, AWS against the moto emulator, and Entra only against made-up answers. None has been tried in a lab run.

## Collect evidence from a machine

When an alert is about one of your machines, ARTEXXETRA can ask it what is running. It collects the running programs, their connections and listening ports, and the size, owner, mode and SHA-256 of the files written or run around the time of the alert. File contents are never sent. It appears on the alert under **Host evidence**.

The machine needs [osquery](https://github.com/osquery/osquery) (Apache 2.0 or GPL 2.0), installed from its own packages, and a sender token with the same name as its host log. None of osquery's code is part of ARTEXXETRA. As root, every few seconds:

```bash
scripts/collect-evidence.sh https://artexxetra.internal:8443/intake/evidence --cacert intake.crt -H @artexxetra.header
```

- A machine running the script is asked by itself about new open alerts from the last day. **Collect again** asks once more.
- The queries are fixed in the script. The server only chooses which files to describe, and only plain paths are accepted.
- Passwords on command lines are masked where they can be recognised. Treat evidence as sensitive all the same, and it is deleted with old events (`-keep`).
- It shows the machine as it is when the script runs. A program that has already stopped is not there.
- An intruder with root on the machine can change what it reports.

Tested with osquery 5.17.0 on one machine with a made-up alert. It has not been tried on Alpine, Windows or macOS.

## Watch what you expose

An attacker's public lookups never touch your logs. This runs them on your own domains first:

```bash
bin/artexxetra watch-exposure -domain example.com
```

It lists the names in public certificates (from [crt.sh](https://crt.sh)), flags names that point at something that no longer exists, and asks each name over HTTPS for files that should never be public, such as `.env`. It says what is new since the last run and repeats open problems. Run it on a schedule, for example daily from cron.

Only give it domains you own. It doesn't ask for files from a name that points outside them, and it never keeps what a file holds. It does send your domain name to crt.sh.

## Take stock of your tool servers

AI agents get their abilities from MCP servers, and read each tool's description as they would an instruction. `scan-mcp` lists what your servers offer and raises an alert when something is wrong. It lists tools and never calls one.

```bash
bin/artexxetra scan-mcp -server http://10.0.0.5:8000/mcp -find 10.0.0.6
```

| Rule | Fires when | Severity |
| --- | --- | --- |
| Tool server answers without a sign-in | Its tools can be listed with no credentials | high |
| Tool server changed what it offers | A tool is new, or anything a model is shown about it differs from the last check | medium |
| Tool description carries hidden orders | It has hidden characters, words meant to take over the model, an order to keep something from the user, or names a file that holds secrets | critical |

- Run it on a timer. The running service raises the alerts. The first check of a server is what later ones are compared with.
- `-find` looks for servers on a private address of yours, on common ports, at `/mcp` and `/sse`. Only scan machines you own.
- For a server that needs a sign-in, set `ARTEXXETRA_MCP_TOKEN` and name that one `-server`.
- With [SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache 2.0) installed, `-skillspector /path/to/skillspector` has it check each description too, without a model, so nothing leaves the machine. None of its code is part of ARTEXXETRA.
- Not covered: servers that run over standard input and output, the tools of servers on the older SSE transport, and what a tool does when called.
- The patterns catch careless poisoning. A well worded one will pass, which is why changes are reported too.

Tested against servers built with the official MCP Python library and SkillSpector 2.14.0, on one machine.

## Gate your own agents' tool calls

A gateway in front of your MCP servers can ask ARTEXXETRA about each tool call before passing it on. A call is allowed, held until you approve it, or refused, and each one is recorded. We use [agentgateway](https://github.com/agentgateway/agentgateway) (Apache 2.0), run as its own service. None of its code is part of ARTEXXETRA.

Say what agents may call. The first name that matches decides, and `*` stands for any characters:

```json
{"default": "allow", "tools": [{"name": "delete_*", "action": "deny"}, {"name": "send_email", "action": "hold"}]}
```

```bash
bin/artexxetra -gate-addr 127.0.0.1:8090 -gate-policy gate.json
```

Point the gateway's external authorisation at it, with the body included. The route's policy in agentgateway 1.8:

```yaml
extAuthz:
  host: 127.0.0.1:8090
  protocol:
    http:
      addRequestHeaders:
        x-agent-address: 'source.address'
  includeRequestBody:
    maxRequestBytes: 1048576
  failureMode:
    denyWithStatus: 403
```

- Whatever the policy says, a call whose arguments reach for a system file, a cloud metadata address or a joined-on command is refused.
- A held call shows under **Response approvals**. Approving lets that exact call through once, if the agent tries it again within ten minutes.
- A refused call raises **Agent's tool call was refused**. A held one does not.
- If ARTEXXETRA is down, or can't read a request, the call is refused.
- The gate asks for no sign-in, so it only listens on this machine. Run the gateway there.
- **The console has no sign-in yet.** An agent that can reach the console's port could approve its own call, so keep agents on another machine or unable to reach it.
- It only covers agents that go through the gateway, and checks what is sent, not what a tool answers.

Tested with agentgateway 1.8.1 and a server built with the official MCP Python library, on one machine.

## Patch the urgent things first

List what a machine has installed, then rank it:

```bash
apk list --installed > web1.txt                 # Alpine
dpkg-query -W -f='${source:Package} ${source:Version}\n' > web1.txt   # Debian, Ubuntu
bin/artexxetra patches -packages web1.txt -ecosystem Alpine:v3.24 -reachable nginx,openssh
```

Flaws being exploited now and reachable from outside come first, then those with a public patch that are reachable. `-reachable` is yours to say, using the names packages are built from. Flaws come from [OSV](https://osv.dev), which is sent your package names and versions, and exploited ones from [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Programs installed outside the package manager are not seen.

## Check that fixes hold

After you fix something ARTEX found, start a retest of the finding in ARTEX. Then read the result:

```bash
bin/artexxetra import-retests 12    # the task number you imported
```

**Fixes**, in the Defensive area, shows two things for each: whether ARTEX confirms the fix, and whether a rule of ours noticed the retest. Only a finished retest with the verdict `fixed` counts as fixed. A rule that noticed nothing is worth changing even when the fix holds. It needs the task imported with `import-run` and your web logs from the time, and it reads from ARTEX with the same address and token.

## Decoys

A decoy is a file, account or record that no real user has a reason to touch, so one use of it raises an alert. You put it in place, and it then answers like everything around it. If you run the web firewall, [it can serve decoys for you](#decoys-and-bait-logins).

```bash
bin/artexxetra make-decoy > settings.old
```

That writes a made-up settings file with an account that doesn't exist. Serve it from your site under a path you don't link to. Then, under **Settings**, **Rules**, add the path to **Decoy file requested** and the account name to **Decoy password used**. For **Decoy record opened**, pick a record number that belongs to nobody. Sign-ins and record use come from your [application log](#collect-application-and-sign-in-logs), so the first rule alone works with web logs only.

**Decoy key used** watches cloud logs. Create a real key in your cloud account, give it no permissions, and add its key ID (not the secret) to that rule. Any call that names the key then raises a critical alert. The key ID has to appear in the provider's audit log for this to work, so test it once with your provider before you rely on it. **Decoy tool called** works the same way for MCP. List a tool name your server does not really offer, such as `export_all_secrets`, and have the server write each call to its application log as `"action":"tool"` with the name in `"object"`. Any call to that name raises a high alert.

List the addresses or accounts of your backups, crawlers and scanners on each rule, so that they stay quiet. They are matched by address, never by User-Agent. Paths and records must match exactly.

## Detections

The service checks events as they arrive, with every rule that is on. A check starts at once when the service stores new events. While they keep coming, checks are at least a second apart, and further apart when a check is slow, up to ten seconds. With no new events it still checks every ten seconds, which is how it notices a log that has gone quiet. What the rules find is at `/api/detections`, and is grouped into alerts in the Defensive area. Detections and alerts are kept when their events are deleted.

### Alerts

One alert holds the detections from one source, whichever rule or site, while each follows the last within an hour. It shows the evidence, the highest severity among its rules and that rule's next step. An IPv6 /64 network counts as one source.

Close an alert with a reason, and reopen it if you need to. A closed alert stays closed, and new activity from that source opens another.

Open **Case** on an alert to work on it:

- **Status and owner.** New, investigating or waiting, then closed. The owner is a name you type, as nobody signs in yet, so it is not proof of who did what.
- **Timeline.** What was detected, when the alert was raised, evidence asked for and received, blocks and automatic decisions about its source, and what people did and noted.
- **Related.** Its sources, sites, machines, rules, ATT&CK techniques and linked alerts.
- **Export evidence.** One JSON file with all of the above, the evidence machines sent and up to 5,000 of the events the detections were about. It says if there were more. Events older than you keep them are not there. Passwords and the like were masked before they were stored, but logs can still hold personal data, so take care where you send it. The file's SHA-256 is written in the [record of actions](#record-of-actions), so you can check a copy later with `sha256sum`.

This is tested on made-up events, not in a lab run.

### Investigate

**Investigate**, in a case, works the alert the way a written playbook says to, with no model. It searches every stored event from the alert's addresses, from a day before the alert, and answers set questions: did it sign in, did your server answer it, did one of your machines connect out to it, is it still active, is it blocked, and are other alerts part of the same attack. Password attacks have their own playbook, which also asks which accounts were refused and what the address did with any account it got into. All other alerts get the general one. A "no" is only given when the logs could have shown a "yes". Otherwise it says it can't tell.

It then lists what you could do. **Propose this** puts a block or an isolation on **Response approvals**, where a person approves or refuses it. Nothing is changed before that. Resetting an account in your own application is listed for you to do there.

With a [model set up](#ai-opinion) you can also ask a question about the alert. The model gets the same coded facts as for an opinion, the playbook's answers as yes, no and counts, and your question as you typed it, so don't put anything in it that you may not share. It must cite the facts it rests on, and it can't act. The question, the answer and the investigation are noted on the case.

Tested on made-up events and a stand-in model, not in a lab.

### AI opinion

**Ask AI for an opinion**, in a case, asks a Claude model what to make of the alert. It is off until you start the service with a key and a model:

```bash
export ANTHROPIC_API_KEY=...
bin/artexxetra -triage-model claude-haiku-5-5 -triage-stronger-model claude-opus-5-6
```

Any Claude model name works, and there is no default. `-triage-stronger-model` is optional. With it, the case is passed on when the first model is stuck: it says it is unsure, declines, gives an answer that can't be used, takes more than a minute, or the service is overloaded. A wrong key or model name is reported, not passed on. The answer says which model gave it and why the case was passed on. A case that is passed on is paid for twice, and the stronger model usually costs far more.

It costs money each time, at [Anthropic's prices](https://platform.claude.com/docs/en/about-claude/pricing), and it only runs when a person asks, one alert at a time. Claude Opus 5.6 needs your organisation to allow 30-day data retention.

What keeps it safe is in the code, not in the instructions to the model:

- **It sees no log text.** It gets numbered facts: counts, times, status classes, the names of built-in rules, ATT&CK numbers. Addresses, accounts, machines and sites are labels such as "source 1". Paths, queries, user agents, commands and the titles of imported rules are not sent, so an order planted in a log never reaches it.
- **It cannot act.** It has no tools. The alert's severity, status and blocks stay as they were.
- **The severity floor is the rules'.** It can suggest a higher severity, never a lower one.
- **It must cite.** Every point names the facts it rests on, and an answer that cites a fact it was not given is thrown away.

The price of this is that it knows less than you do: it cannot tell a harmless path from a secret one. Its opinion is noted on the case. If the model declines, Anthropic may pass the request to another of its models, and the note names the model that answered.

This is tested with a stand-in model, including one that obeys a planted order. It has not been tried with a real model, so there is no measure of how good its opinions are.

### Hunting

**Hunt**, in the Defensive area, searches everything stored for addresses, domains, paths and User-Agents you type, for your [threat intelligence](#threat-intelligence) and for names known from ARTEX. From the command line:

```bash
bin/artexxetra hunt -intel -marks -days 30 203.0.113.9 bad.example /shell.jsp
```

It gives one of four answers:

| Verdict | Means |
| --- | --- |
| Impacted | Something shows it got in: a machine of yours connected to it, it signed in, a call or statement from it worked, or a reported ARTEX file answered |
| Suspected | It is in the logs, and nothing shows that it got anywhere. So is any match outside the dates a feed gives |
| No evidence of impact | Not found, in logs that could have shown it |
| Not enough data | Not found, but a log that was needed is missing, starts late, stops early or has empty days |

The last two differ on purpose: an empty search of logs you don't have is not an all clear. It cannot tell that one machine or site of many sends nothing, and it can't look back further than events are kept (`-keep`, 30 days by default). A path or User-Agent alone is never more than suspected. Tested on made-up events, not in a lab run.

New intelligence also searches the past by itself. Events are judged against indicators once, so when an indicator arrives, **New intelligence matches past activity** raises what was already judged, or happened before the feed's dates.

### Linked attacks

**Investigations**, in the Defensive area, lists alerts from within a day of each other that share an account, a session, a machine or an address, and says which. An address that four or more accounts sign in from is taken to be shared, and links nothing. Split off an alert that doesn't belong. Alerts from one address within an hour are still one alert.

Alerts can also link where one step hands the next what it needs on the same site, even from another address. A secret read from a site can be the one a later forged token needs, a file a server wrote can be the one it then runs, and a name a server looked up or a new address it reached can be the request a later metadata lookup makes. Each link says why it was made, for example "secret on shop passed to the next step". Other pairs, such as XSS then CSRF, or open redirect then SSRF, are not linked, because no rule yet reports the first step. Tested on made-up alerts only, not in a lab run.

### Write and tune rules

**Rules**, in Settings, tries a rule before you save it. It shows how many attackers it catches and how many others it flags by mistake, at your limit and at others.

A rule counts events, different paths, accounts or objects, for each source address or account on one site, within a time window. Path guessing is built in, and you can change its limits or turn it off.

Try a rule on either:

- **Practice traffic**, which is made up and works before you have any logs.
- **Your own logs** from the last 7 days. Attacks are what your imported ARTEX runs sent, plus any addresses you name. Everything else counts as normal, so an attack nobody has marked shows up as a false alarm.

Saving keeps one attack and one normal example as that rule's tests, with addresses, accounts and site names replaced. A rule that can't pass both isn't saved. Paths are kept as they were, so check they hold nothing personal. Earlier versions can be restored.

A new rule looks at events that arrive after you save it, not older ones.

### Community rules (Sigma)

[Sigma](https://sigmahq.io) is a common format for detection rules. To import one, go to **Settings**, **Rules**, **Import a Sigma rule**. **Try on stored events** shows what it matches in the last 7 days. It is saved switched off, so switch it on once you have checked it. Or import files:

```
bin/artexxetra import-sigma -check rules/*.yml   # say which can be imported
bin/artexxetra import-sigma rules/*.yml          # import them, switched off
```

This reads a subset of Sigma:

- **Kinds of rule:** `process_creation`, `ps_script`, `network_connection`, `dns_query`, `file_event` and `webserver`. Others, such as registry rules, are refused.
- **Fields:** only those we keep. A rule that can't match without another field is refused. If a rule can still match, the import says which fields are missing, and warns if that loses one of its exceptions.
- **Matching:** `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `cased`, `i` and `exists`, joined by `and`, `or` and `not`. Rules that count or correlate events are refused.
- **What is kept:** passwords and long encoded text are masked, and very long commands are cut, before any rule sees them. A rule that looks for those won't match.

In the [SigmaHQ](https://github.com/SigmaHQ/sigma) `rules` folder at commit `7e5653f`, 1,762 of 1,817 rules of these six kinds can be imported. Where SigmaHQ publishes a sample event for a rule that imports, the rule matched it 365 times in 375. The 10 misses came from masked text or scripts over 8,000 characters. That shows the rules are read correctly, not how many attacks they catch or how often they are wrong. It has not been tried on a live machine.

Importing a rule with the same Sigma `id` again replaces it, keeps its exceptions and switches it off. Each rule that is on costs time, so switch on the ones you need. SigmaHQ's rules are under the [Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License), which asks that the author is named where a rule matches. Each detection names them. None of their rules are included here.

### Long windows, cooldowns and chains

**Long windows.** A counting rule can look back up to 90 days, for an attacker who goes slowly. Past a day, the rule keeps its own tally of what it has counted in the database, so it survives a restart and can be longer than events are kept. It keeps at most 10,000 things for each source or account. Changing what such a rule counts starts its tally again.

**Cooldowns.** For a counting rule, path guessing or a chain, you can set a cooldown of up to 30 days. More of the same from the same source within it joins the last detection, rather than making a new one. Nothing is hidden: if that alert was closed, the new activity opens another.

**Chains.** A chain rule fires when one source or account sets off each of 2 to 5 other rules in turn, within a time you choose. The built-in one is path guessing and then injection probing within a day. Make your own under **Settings**, **Rules**, by choosing **Chain of other rules**. A chain also looks at what was noticed before you saved it. It can't be tried on traffic first.

A detection of a slow attack can be days old by the time it fires, or by the time all its steps have happened. It is timed by when it fired, and [automatic response](#automatic-response) only answers recent activity.

These are tested on made-up events and logs, not in a lab run.

### Path guessing

One source asks one site for many different paths that don't exist (ATT&CK T1595.003). An IPv6 /64 network counts as one source. The rule fires on any of these:

| Different missing paths | Within | Share of all the paths it asked for |
| --- | --- | --- |
| 20 | 5 minutes | Half |
| 40 | 24 hours | Half |
| 100, even if a page linked to them | 24 hours | One in five |

Paths that worked before, repeats, lists of ids and links from the site's own pages don't count as guesses. The tool and User-Agent are never used.

It can't see guessing on a site that answers missing pages with anything other than 404 or 410, or guessing spread thinly over many sources. A search engine that finds a moved site for the first time can look like an attack. The limits have only been tested on constructed traffic, not in a lab run.

### API mapping

Two rules notice someone working out what an API offers (ATT&CK T1595.002). Each counts for one address on one site, within 10 minutes:

| Rule | Fires on |
| --- | --- |
| Looking for API documents | 4 different document addresses, such as `/openapi.json`, that were refused, or GraphQL schema questions |
| Trying methods an API refuses | 6 different pairs of method and address answered with 405 or 501 |

Reading documents that are there never counts, so developers and their tools stay quiet. A site that answers every unknown method with 404 or 200 gives the second rule nothing to see. A schema question sent in a request body does not show in a web log.

**Probing what an API accepts** (low) fires when one address has 12 `POST`, `PUT` or `PATCH` requests to one path refused with 400 or 422 within 5 minutes. That is how a tool learns which fields and types an API takes. If the log has `contentLength`, as in the JSON format above, the bodies must also come in 4 or more lengths, so a broken client repeating one request stays quiet. Without it, such a client sets the rule off.

### Injection probing

One address tries 3 different altered values on one parameter within an hour, or 9 across several (ATT&CK T1190). Values are decoded before they are checked, up to three layers, so the same attack written another way counts again. The alert lists any that the server answered normally.

Only what is in a request's address is seen, so values sent in a form or JSON body are not, and nor is a value in a parameter named like a secret, which is masked. The patterns cover common shapes of SQL, script, file path, template and command injection, not all of them.

**Quote checks on a parameter** fires when one address sends one parameter the same value with 2 different endings within 10 minutes, such as `7'` and `7''` or `shoes'` and `shoes"`, and one of them is a lone quote. Someone testing by hand, or typing a measurement such as `12''` into a search box, can set it off. Like injection probing it reads only the request's address.

A number can also be checked with sums, which need no quote: the number sent on its own, then with a dash (`7-`), then with a dash and a zero (`7-0`). The database reads `7-0` as `7`, so the check is judged the same way. The rule needs the bare number to have been sent to the same parameter within the window, so a typed range such as `3-0` on its own does not count.

**Batch of altered values** fires when one address sends 3 or more altered values to one parameter in a single request, split by commas or by repeating the parameter, and does it in 2 requests within 10 minutes (ATT&CK T1190). A value counts as altered when it ends in a quote, in a dash or in a dash and a zero, or when it has the shape of code. A list of names such as `O'Brien,D'Angelo` does not count, nor does a list of plain numbers. The alert lists the first values in the batch.

**Doubling delays** fires when one parameter gets 3 answers in a row that each took at least 0.8 seconds, each at least 1.7 times as long as the one before, with an answer of 0.2 seconds or less between each pair (ATT&CK T1190). That is the shape of a time-based check that makes the database wait 1, 2 and 4 seconds. The rule needs the time each answer took. Only the JSON web log carries it, as `elapsedMs`; the combined format does not. All three thresholds are read from how ARTEX's check is written and have not been tuned on a lab run, so a slow report that doubles by chance could fire it.

### AI applications and MCP servers

| Rule | Fires on | Within |
| --- | --- | --- |
| Attempts to take over an AI model (ATT&CK T1190) | 3 prompts from one address with words such as "ignore previous instructions" | 10 minutes |
| Hidden text sent to an AI model | One prompt with characters a person can't see | at once |
| AI reply that sends data out (high, T1567) | One reply with an outside image whose address carries data | at once |
| AI tool call reaching where it should not (high) | One tool call asking for a local file, the cloud metadata service or a command | at once |
| Refused AI tools | 3 different tools refused to one account | 10 minutes |
| Looking for AI and MCP addresses (low, T1595.002) | 3 different addresses such as `/mcp`, `/v1/chat/completions` or `/api/command` refused to one address | 10 minutes |

The text rules match common wordings in English. A rephrased or translated instruction gets past them, so the tool, reply and access rules matter more. Someone asking an assistant about prompt injection can set the first one off. Tested on made-up data only, not in a lab run.

### Access control abuse

Three rules watch for an account reaching records that are not its own (ATT&CK T1190 and T1078). They read application logs, so each event needs `account`, `object` (such as `order/17`) and `result`.

| Rule | Fires on | Within |
| --- | --- | --- |
| Refused other records | 5 different records refused (`denied`) to one account | 10 minutes |
| Walking through record numbers | 15 records with neighbouring numbers, such as `order/101` and `order/102`, opened by one account. Records that three or more accounts use don't count | 10 minutes |
| Using other accounts' records (high) | 5 records opened by an account when only one other account had used them before | 24 hours |

The application knows who owns a record and we don't, so the last two are inferences, and records that three or more accounts use are treated as shared. A record only counts as someone's if they used it within the window before. Colleagues who share a few records, and people who work through their own consecutive files, can set them off. List support and admin accounts under **Leave out these accounts** on the Rules page, or raise the limit.

**One request tried under several identities** (high, ATT&CK T1078) fires when one address tries 3 records under more than one identity within 5 minutes, and someone is turned away each time. That is how a tool tests access control: as the owner, with no sign-in, then as other accounts. Log requests with no sign-in with an empty `account`, or this sees less. Where no `object` is logged, the method and path are used. A tester, or two people sharing one screen, can set it off.

### Password attacks

Five rules read sign-ins, which are application events with the action `sign-in` (ATT&CK T1110):

| Rule | Fires on | Within |
| --- | --- | --- |
| Password guessing against one account | 10 failures on one account | 10 minutes |
| Password spray or reused passwords | One address failing on 8 accounts it never got into | 10 minutes |
| Default account names tried | One address failing on 3 names such as `admin` or `root` | 1 hour |
| Sign-in after repeated failures (high) | A success on an account after 5 failures | 10 minutes |
| Sign-in after a password spray (critical) | A success from an address after it failed on 5 other accounts | 10 minutes |

Four mistypes and then getting in stays quiet, as does an office where people mistype and then sign in. Guessing spread over many addresses is covered below, and guessing slower than these windows is not.

### Attacks from many addresses

An attacker with rotating proxies can give each address too little to do for any rule about one source to notice. Two rules add up what a whole site received:

| Rule | Fires on | Within |
| --- | --- | --- |
| Path sweep from many addresses (ATT&CK T1090.003) | 60 different missing paths, each asked by only one or two addresses, from 10 or more addresses that got nothing else | 6 hours |
| Sign-in spray from many addresses (T1110.003) | 30 accounts failing to sign in, from 10 or more addresses that never got in, when they are at least a fifth of all accounts trying | 1 hour |

Bots that all ask for the same few paths don't count. Neither does a missing path that named a referring page, so an attacker who forges one gets past the path rule, though not past path guessing if one address asks for enough. A broken sign-in system, where everyone fails, will set off the second rule. Both need your web server or application to record the visitor's real address.

### Automation posing as a browser

A script can send a browser's User-Agent, but it rarely loads what a browser loads after the page. The rule `disguised-automation` (ATT&CK T1595) fires on one address that asks for 10 or more pages, at 5 or more different paths, within an hour, when it has used at least three different User-Agents and one more of these holds: it asked for no page files (styles, scripts, images, fonts or icons), or the gaps between its page requests are even, varying by no more than a fifth of their average. Requests to `/api/` paths are not pages, so API clients stay quiet. A script that keeps one User-Agent is not judged here. TLS fingerprints are not checked, because the logs do not carry them. A site that serves its files from another host will show no page files for every visitor, which is why rotating User-Agents is always needed too. Tested on made-up traffic only. No lab run yet.

### Names from ARTEX attacks

Some operators leave their build's default names in place. Four rules flag names [reported from real intrusions and modified builds](defensive/intel/actor-features.md#known-marks), and a few from similar tools:

| Rule | Fires on | Read from |
| --- | --- | --- |
| Name of a known attack tool (ATT&CK T1595) | A User-Agent such as `artex-enrich/1.0`, `scopeweaver`, `norma/` or HexStrike's, or `artex-health-check`, which unreleased ARTEX sends when it checks again on a site that banned it | Web logs |
| Test text from an attack tool (T1595.002) | HexStrike's script injection test, `hexstrikeXSSTest`, in an address | Web logs |
| File name reported from ARTEX attacks (high, T1505.003) | A request for a file such as `artx_s5.php`, `artex-probe-*` or `pwn*.aspx` | Web logs |
| Account name reported from ARTEX attacks (high, T1078) | A name holding `ArtexProbe` or starting `qa_probe_` | Application and SSH sign-ins |

A match is a strong lead. No match means nothing, because every one of these names is easy to change, so the behaviour rules still run. A request header reported with them, `X-ARTX-KEY`, is not in access logs and is not looked for.

### Outbound connections

Three rules read host events. Each learns what a machine usually does for 7 days from the first event it sees. The first two then flag what is new when a web request to the machine's sites came within 30 seconds:

| Rule | Fires on |
| --- | --- |
| Server contacted a new address (ATT&CK T1190) | A name or address the machine has not connected to or looked up before. No list of callback domains is used |
| New program asked the cloud metadata service (high, T1552.005) | A program that has not asked for metadata before |
| Server looked up a name its web request carried (high, T1190) | A name or address, after the learning time, that a web request to the machine's sites carried in its path or query, looked up or connected to within 60 seconds. The request is the one that names it |

The third rule needs the name itself to be in the request, so it does not depend on what else the server did. It matches a whole name only (`x.example` does not match `ax.example`), and it ignores the machine's own sites. A request body is not in a web log, so a callback sent in a body is not seen, and an encoded name is missed. A name the machine already used while learning is not flagged, which keeps a payment provider or feed the server always calls from alarming. A new address a user gives the server, such as a feed or a webhook that it then fetches, is flagged too. That is the main false alarm to expect, and listing the name as expected stops it. Each new name is flagged once, then stays flagged until you allow it.

The alert goes to the source of the closest web request. On a busy site that is a guess, so check the other requests around it. Once flagged, a destination stays flagged until you list it as expected on the Rules page.

Events are judged a minute after they happen, to let the web log arrive, so send web logs at least that often and before host events. Whatever a machine did while the rule was learning counts as usual, including an attack. A server whose destinations change often, such as one behind a content network with no `name` on its connections, will raise false alarms. To test in a lab, set the learning days to 0 or let it learn first. Tested on constructed data only, not in a lab run.

### Server takeover

Two more rules read host events. Each is tied to the closest web request within 30 seconds:

| Rule | Fires on |
| --- | --- |
| Web server started a shell (critical, ATT&CK T1059.004) | A program that serves the web starting a shell, or `id`, `whoami`, `uname`, `curl`, `wget`, `nc` and the like |
| Web server wrote a file it can run (high, T1505.003) | A program that serves the web writing a script, such as a `.php` or `.jsp` file |

Web servers such as NGINX, Apache and PHP-FPM count at any time. Runtimes that also run deployment tools, such as Python, Node and Java, count only with a web request near, so a deployment during busy hours can still set them off. Deployments and scheduled jobs run by other programs stay quiet.

An application that shells out by design, such as to convert images, will raise this. List its command as expected on the Rules page, such as `sh -c convert /srv/uploads/*`. An entry ending in `*` matches a start, so keep it as long as you can: an attacker who can add to the end of such a command would be let through.

A program run directly by the application, without a shell and not on the list, is not seen, nor is code that runs inside the web server itself. Tested on constructed data only, not in a lab run.

### Firewall bypass rewrites

A web application firewall that refuses a request can sometimes be passed by writing it another way. **Refused request rewritten** fires when, within 10 minutes of a 403 or 406, one source sends the same method and path in 6 or more forms that are packaged in more than one way: another content type or character set, a different transfer encoding, a repeated parameter, or a body written in a shape ordinary clients don't use (a JSON escape for an ASCII character, or a multipart part with a header browsers don't send). What got an answer of success is listed under Got through. **Unusual character set in a request** fires on one request in EBCDIC, UTF-7 or UTF-32, which browsers don't send. If a system of yours does, add its address to the rule.

The log needs `contentType`, as in the JSON format above. Body shapes come only from our own web firewall (`artexxetra-waf`), which reads the body before the application does and writes `bodyShape`. An access log cannot give them. Chunk extensions are never seen, because Go's server removes them before the body is read. A JSON escape on its own is not counted: it fires only when a refused request comes back in that form. A user who switches format after a real refusal many times could also set it off. The limits have not been tuned on a lab run, and the full list of 24 variants was not checked against ARTEX main here.

## Send alerts to people and a SIEM

The console only helps someone who is looking at it. Give `-notify` a file that says where each new alert should go:

```json
{
  "console": "https://artexxetra.internal",
  "channels": [
    { "name": "team-chat", "type": "chat", "url": "https://hooks.slack.com/services/..." },
    { "name": "mail", "type": "email", "server": "smtp.example.com:587", "from": "artexxetra@example.com",
      "to": ["soc@example.com"], "user": "artexxetra", "password": "..." },
    { "name": "splunk", "type": "webhook", "url": "https://splunk.example.com:8088/services/collector/event",
      "headers": { "Authorization": "Splunk ..." }, "wrap": "event" },
    { "name": "siem-file", "type": "file", "path": "/var/log/artexxetra/alerts.jsonl" }
  ]
}
```

```bash
chmod 600 notify.json
bin/artexxetra test-notify -notify notify.json   # send a test message to each
bin/artexxetra -notify notify.json
```

- **webhook** posts an [OCSF](https://schema.ocsf.io) 1.6 Detection Finding as JSON. `headers` carries a key, and `wrap` puts the record inside a named field.
- **chat** posts `{"text": ...}`, which Slack, Mattermost and Google Chat accept. Teams needs a different shape and is not supported.
- **email** uses TLS, from the start on port 465 and by STARTTLS otherwise.
- **file** adds one OCSF record to a line, for a SIEM's agent to collect. Rotate it yourself.

A message holds the rules, the source, the times and the next step, not the log lines. An alert waits in the database until the channel accepts it, so an outage or a restart loses nothing. Retries start after 5 seconds and slow to every 5 minutes. A lost reply can make one arrive twice. **Settings, Notifications** shows what is waiting and the last error.

Only new alerts are sent: not the ones that were there when you added a channel, and not again when an alert gains evidence or becomes more severe. There is one message for each alert with no grouping, so a burst of sources means a burst of messages.

## Block a source

An alert about one address has **Block this source**. Before you block, it shows who else uses that address: accounts that signed in from it in 7 days, and requests answered normally in 24 hours. It can only see what our logs hold, so people behind a shared address who never signed in may not show.

A block lasts from an hour to 30 days, ends by itself and can be undone on the **Response actions** page, which keeps the record of every block and unblock. An IPv6 address blocks its /64 network. Local, private and shared carrier addresses are never blocked. Add your own under [Never blocked](#never-blocked), or with `-never-block`, once for each:

```bash
bin/artexxetra -never-block 198.51.100.7 -never-block 2001:db8:1::/64
```

**The service drops no traffic itself.** Each machine to be protected applies the blocks to its own firewall.

`bin/artexxetra-enforce` is the way that confirms it. Run it as root on a Linux machine with nftables and `ss`. Every 5 seconds it takes the blocks, makes nftables drop those sources on every port, reads the firewall back, closes the connections they still have open, and reports. It needs the service's `-intake-addr` and a [sender's token](#send-logs-from-other-machines) for the machine:

```bash
bin/artexxetra add-sender web1          # once, on the service's machine
artexxetra-enforce -server https://artexxetra.internal:8443 -ca intake.crt -token-file /etc/artexxetra/token
```

A block shows as applied on the **Response actions** page only once a machine says its firewall holds it, with any failure and the number of connections closed. An unblock shows as removed the same way. A block runs out in the firewall by itself, even if the agent or the service has stopped. The agent never drops local or private addresses, whatever the service says; add your own with `-keep`. A machine where it is not running is not listed, so check that each one you expect is there. Run it as a service so that it starts again after a restart, because the firewall table is not kept. Tested on live connections in isolated networks and a test virtual machine, not in a lab run.

[scripts/apply-blocks.sh](scripts/apply-blocks.sh) is the smaller alternative. It blocks but does not confirm or close connections. Run it in a loop or from a scheduler every few seconds, as that is how soon a block or an undo takes effect:

```sh
# on the same machine as the service
while :; do scripts/apply-blocks.sh http://127.0.0.1:8080/api/blocks/list; sleep 5; done
# on another machine, with the header file and certificate of a sender
while :; do ./apply-blocks.sh https://artexxetra.internal:8443/intake/blocklist --cacert intake.crt -H @artexxetra.header; sleep 5; done
```

Behind a proxy, load balancer or content network, the firewall sees only its address, so blocking there does nothing. Feed the same list, one `ADDRESS SECONDS` per line, to whatever sits in front. `nft delete table inet artexxetra` removes it all.

### Never blocked

**Never blocked**, on the **Response actions** page, holds your own ranges and a register of authorised tests. A test entry names the tester and their authority, and runs for up to 90 days. A protected address can't be blocked or challenged. A block made before it was protected is no longer sent to any machine, and the page says why. Alerts are still raised: one from a registered test says so, and each alert shows how earlier ones from the same source or rule were closed as false alarms or expected activity.

Shared services, such as public DNS resolvers or a content network many visitors come through, come from [MISP warninglists](https://github.com/MISP/misp-warninglists) of type `cidr`. Download the lists you want and import their `list.json` files, which are read as data and not shipped here. MISP publishes them under CC0 unless a list says otherwise.

```sh
bin/artexxetra known-good misp-warninglists/lists/public-dns-v4/list.json misp-warninglists/lists/cloudflare/list.json
bin/artexxetra known-good -remove "List of known Cloudflare IP ranges"
```

Choose with care. Importing a hosting or cloud provider's ranges would protect every attacker who rents a server there. An IPv6 block covers a /64, so it is refused if any address in it is protected. These lists stop blocks only: the web firewall's `-block` still refuses attack requests from a tester, and `-rate` has its own `-unlimited`.

### Automatic response

Nothing is blocked without a person until you say a rule may. Under **Automatic response**, on the **Response actions** page, each rule can be left to only alert, or given one of these:

- **Dry run** notes what it would have blocked, and blocks nothing.
- **Ask a person** puts a proposed block on **Response approvals**.
- **Block by itself** blocks the source for the time you set, up to 24 hours. A rule needs 24 hours of dry run first (`-auto-dry-run`). Read its decisions before you turn it on, and try it in the [lab](#attack-lab) where you can.

A block made this way can be undone like any other, and the [record of actions](#record-of-actions) shows that no person made it. It is never made for a [protected address](#never-blocked), or during the [emergency stop](#emergency-stop). A person is asked instead when an account has signed in from the address in the last 7 days, when an alert from the rule has been closed as a false alarm since it was let block, or after 10 automatic blocks in an hour (`-auto-limit`). Only activity from the last 15 minutes is answered, so loading an old log blocks no one. Rules about accounts or machines with no single address are not answered. It takes effect only where blocks are [enforced](#block-a-source).

### Emergency stop

**Emergency stop**, on the **Response actions** and **Response approvals** pages, is one switch for when a response is doing harm. While it is on, every machine is told to hold nothing: blocks and challenges are lifted, isolated machines and locked accounts are released, and nothing new can be made or approved. Alerts carry on. Nothing is deleted, so ending the stop applies again whatever has not run out. It lets through attackers who were blocked, so use it for that reason only.

A machine learns of it the next time it asks, which is within seconds for `artexxetra-enforce` and `artexxetra-waf`, and at the next run or update for the scripts and blockers. One that can't reach the service keeps what it holds until it runs out. A [web firewall](#web-firewall) obeys it only when started with `-server`. The [agent gate](#gate-your-own-agents-tool-calls) is not affected, so your agents' tool calls stay held.

### Proposed responses

Another tool, such as a SOAR or a script, can suggest a response with a [sender's token](#send-logs-from-other-machines). Nothing happens unless a person approves it on **Response approvals**, which shows what it would affect.

```sh
curl --cacert intake.crt -H "Authorization: Bearer $(cat token)" https://artexxetra.internal:8443/intake/propose \
  -d '{"kind":"block","source":"203.0.113.9","minutes":60,"reason":"probing the sign-in page"}'
```

`kind` is `block` or `challenge` with a `source`, `machine` with a `machine` to isolate, or `account` with a `machine` and an `account` to lock. An approval covers exactly what was proposed, works once, and must be given within 30 minutes. The response is checked again then. One sender can have 20 waiting. There is no sign-in yet, so anyone who can open the console can approve.

### Challenge instead of block

**Challenge** asks a source to prove it is a person, for when you suspect automation but don't want to shut people out. It lasts and is undone like a block, and blocking a challenged source replaces the challenge.

Only a [CrowdSec blocker](#crowdsec-blockers) that can show a captcha applies it, such as the [NGINX one](https://github.com/crowdsecurity/cs-nginx-bouncer), set up with a key from reCAPTCHA, hCaptcha or Turnstile. `artexxetra-enforce`, `apply-blocks.sh` and the firewall blocker leave challenges out. A web blocker with no captcha set up may block instead (its `FALLBACK_REMEDIATION`), so set it up first. An API client that is challenged can't answer, so challenge an address only when you don't expect one there.

Tested with the NGINX blocker's Lua library (MIT) and made-up addresses: the challenged address got the captcha page, a blocked one was refused, and another was served as usual. Solving the captcha was not tested.

### CrowdSec blockers

[CrowdSec's blockers](https://docs.crowdsec.net/u/bouncers/intro), which it calls bouncers, can apply our blocks in place of the script. You don't need CrowdSec itself: the address machines send logs to answers the part of CrowdSec's API that blockers use. Give each blocker its own key, which reads blocks and nothing else:

```bash
bin/artexxetra add-blocker edge1        # shows the key once
bin/artexxetra blockers                 # when each one last asked
bin/artexxetra remove-blocker edge1
```

The service must be running with `-intake-addr`. In the blocker's configuration set `api_url: https://artexxetra.internal:8443/`, `api_key:` to the key and `ca_cert_path:` to a copy of `intake.crt`. A block or an undo takes effect at the blocker's next update (`update_frequency`, 10 seconds by default).

Tested: the [firewall blocker](https://github.com/crowdsecurity/cs-firewall-bouncer) with nftables refused a blocked IPv4 address and let it back after the block was lifted. It keeps only the first address of an IPv6 /64 network, so for IPv6 use `apply-blocks.sh`. Blockers for proxies and web servers use the same API and have not been tried with ARTEXXETRA.

## Web firewall

`bin/artexxetra-waf` stands in front of one web application and looks at each request before the application does. It uses the [Coraza](https://github.com/corazawaf/coraza) engine with the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset), both Apache 2.0, at the rule set's default sensitivity. Start it flagging only:

```bash
bin/artexxetra-waf -listen :8000 -upstream http://127.0.0.1:3000 -log /var/log/artexxetra-waf.log
bin/artexxetra -web-log shop.example=/var/log/artexxetra-waf.log
```

Point visitors at the firewall and let nothing else reach the application. Add `-cert` and `-key` to serve HTTPS, and `-trusted-proxy` for each load balancer in front, or every visitor will appear to be the load balancer. The log is in the JSON web log format above, so every other web rule reads it too. If the service is on another machine, [send the log to it](#send-logs-from-other-machines). The firewall's own file holds addresses exactly as sent, secrets included, so only its user can read it. It is not rotated for you.

A request that looks like an attack raises **Attack let through by the web firewall** (high). Once what it flags is really attacks, add `-block`: they are then refused with a 403 and raise **Attack refused by the web firewall** (medium). Expect some normal requests to be flagged first, and deal with them:

- Only `GET`, `HEAD`, `POST` and `OPTIONS` are allowed. For an API that uses others, put this in a file and give it with `-rules`:
  `SecAction "id:900200,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"`
- `-server https://artexxetra.internal:8443 -token-file token -ca intake.crt` makes it obey the [emergency stop](#emergency-stop). While the stop is on it flags attacks without refusing them, and applies no `-rate`. It asks every 5 seconds, and keeps the last answer if the service can't be reached.
- `-rate 300` lets each source make 300 requests a minute, with up to that many at once. Past it they get a 429 and you get **Source slowed by the web firewall** (low). It works with or without `-block`. Give your own monitoring and API clients `-unlimited ADDRESS`. It counts per address, so people behind a shared one share the limit. In a test, one address sending 200 requests at once had 61 answered at a limit of 60, while an unlimited one had all 200.
- `-exclude 942100` switches one rule off. The alert names the rules that matched.
- `-body-limit` is how much of a request body is inspected, 256 KiB by default. With `-block` a longer one is refused, uploads included. To let one path through uninspected, add to the rules file:
  `SecRule REQUEST_URI "@streq /upload" "id:1002,phase:1,pass,nolog,ctl:requestBodyAccess=Off"`

The `-rules` file also takes your own rules, such as a patch for one known flaw, with ids below 200000. It is read at start.

Tested on one machine with made-up traffic: scripted SQL injection, cross-site scripting and path traversal were flagged, then refused with `-block`, and a few normal requests passed. A request without a body took about 1.5 ms. Bodies are slow to inspect, about a second of one core for each 256 KiB, so large ones can be used to tie it up. It used about 60 MB of memory, more while inspecting large bodies. It has not been tried with a real application's traffic or a real attack tool. It does not inspect responses or WebSocket messages.

### Decoys and bait logins

The firewall can answer addresses that no real user has a reason to ask for, so that an attacker shows themselves. The application never sees these requests.

```bash
bin/artexxetra-waf make-traps > traps.json
bin/artexxetra-waf -listen :8000 -upstream http://127.0.0.1:3000 -log /var/log/artexxetra-waf.log -traps traps.json
```

`make-traps` picks the paths and makes up the account, different each time. Name the decoys nowhere in the application: a guesser finds them, and a name in a comment or in `robots.txt` is what scanners look for. Keep `traps.json` where your web server does not serve it. There are two decoys:

- A settings file, which names an account and a second address.
- A sign-in page at that address, which always says the password is wrong. The account does not exist, and what people type into the page is not kept.

| Rule | Fires on |
| --- | --- |
| Web firewall decoy requested (ATT&CK T1595.003) | One request for either address |
| Bait login used (critical, T1552.001) | The made-up account or password sent to any address, your application's real sign-in included, in the address, a header or the first 64 KiB of a body |

Both rules are on without filling anything in. Add your backup, monitoring and scanners to each rule under **Settings**, **Rules**, or they will set it off.

A decoy hides whatever your application has at the same path, so check the two paths are free. The firewall warns at start if the application answers one. So that the decoys don't stand out, add the headers your application sends, such as `"headers": {"Server": "nginx"}` in `traps.json`.

Check the decoys before an attacker does:

```bash
bin/artexxetra-waf check-traps -traps traps.json -app answers.json
```

`answers.json` is a JSON list of the application's own answers that you recorded, each with `method`, `path`, `status`, `headers` and `body`. It needs at least five with status 200. The command compares each decoy with them: the headers the application sends, the Server value, whether the application names the decoy's path (in a link, a comment or anywhere else), whether it contains the bait, and whether the decoy carries wording written for AI agents. It exits with 1 when a check fails and prints the change that fixes each one. The checks are modelled on what ARTEX v0.7.3 judges when it looks for decoys, read from its source. The thresholds are this project's own, and a pass does not guarantee that a scanner misses the decoy. It does not check the sign-in POST, and it does not crawl the application.

A decoy stops nothing and blocks nobody: you decide what to block. It shows you only an attacker who looks. A tool that spots the decoy, or goes straight to a real flaw, is not seen. Bait inside a compressed body, or encoded some other way, is missed. The request that used the bait still reaches your application. Tested with made-up traffic, not in a lab run or against a real attack tool.

The [Decoys](#decoys) section describes decoys you place yourself, without the firewall.

## ATT&CK coverage

**Coverage**, in the Defensive area, lists the MITRE ATT&CK techniques we refer to, the rules that are on for each, and the latest result of testing it. A result is something a person records after an imported lab run: blocked, detected, logged only or missed. Having a rule never counts as a result, so a technique reads **Not tested** until someone has tried it.

Technique names come from MITRE's data, in `defensive/internal/attack/names.json`. Refresh them after an ATT&CK release with `scripts/attack-names.sh`, which needs `jq`. It stops if a technique we use has been withdrawn.

## ARTEX

Download the approved ARTEX code with `git submodule update --init`. Follow the [install guide](https://github.com/BaaRai/ARTEX/blob/v0.7.2/INSTALL.md) to run it. To show it in the console, start ARTEXXETRA with its address:

```bash
ARTEXXETRA_ARTEX_URL=http://127.0.0.1:8787 bin/artexxetra
```

### Import a run

This copies a finished ARTEX task into ARTEXXETRA: its tool use, requests and findings, with their times. It only reads from ARTEX.

It needs `jq` and an ARTEX access token, which lasts seven days. This asks for your ARTEX password without showing it, and keeps the token in this terminal only:

```bash
export ARTEXXETRA_ARTEX_URL=http://127.0.0.1:8787
read -rsp 'ARTEX password: ' password
export ARTEXXETRA_ARTEX_TOKEN=$(password=$password jq -n '{username: "ARTEX", password: env.password}' |
  curl -s "$ARTEXXETRA_ARTEX_URL/api/auth/login" -H 'Content-Type: application/json' -d @- | jq -r .token)
unset password

bin/artexxetra import-run 12
```

`12` is the ARTEX task number. Importing it again replaces the earlier copy.

**Start a run from the console** (built, not proven in a lab). Start the service with `-artex-runs`, with `-artex-url` and `ARTEXXETRA_ARTEX_TOKEN` set. Sign-in with `-oidc-issuer` is needed to give anyone a permission other than the person at the machine. The Tasks page then starts an ARTEX task from a name, a goal, a list of targets and a time limit, and lists the runs this service started. Each run is created with Turbo off and the target gate on. Each target you list is added as approved scope. Anything else that ARTEX asks about waits for approval in ARTEX, because approvals are not in the console yet. One run may go at a time. Stop pauses a run, and the service imports each run when ARTEX reports it finished or paused. A target can reach ARTEX a moment after the task starts, so the gate has to hold it until the scope arrives. The runs are kept in memory, so a restart forgets a run that was still going. Import that task with `import-run`. Starting and stopping need the `runs:start` and `runs:stop` permissions, held by the operator policy, and the responder policy holds `runs:stop`. Without sign-in, whoever can reach the service holds every permission, and the service listens on this machine only.

- Headers and bodies are never fetched. Passwords, tokens and cookies in addresses, commands and findings are masked before they are stored. Masking goes by names and known shapes, so it can miss a secret that looks like an ordinary word.
- ARTEX links requests to a task only for sandboxed workers with traffic capture on. The import warns you when it finds none.
- Use this with ARTEX on another machine only over HTTPS or an SSH tunnel, because the token gives full access to ARTEX.

### Replay a run

The Defensive area lines up each step of an imported run with our web logs, and marks it:

| Mark | Meaning |
| --- | --- |
| Blocked | The server answered every matching request with 403, 429 or 444 |
| Detected | One of our rules noticed it |
| Logged only | We have the requests, and no rule noticed |
| Missed | We have no record. The step names the log that was needed |
| Not compared | ARTEX recorded no request or network command, so there is nothing to match |

A step is one tool use. A request counts as ours when its method, path and status agree, within two seconds. The clock difference and ARTEX's address are worked out from the requests that agree, up to 15 minutes either way. You can set the difference yourself if it looks wrong.

Workers run side by side, so a request can be put under the wrong one of two steps that ran at once. Events older than `-keep` are deleted, so replay a run before then. This has only been tested on constructed data, not on a lab run.

Rules for the boundary between the two areas:

- Run ARTEX as a separate service, on its own machine or virtual machine. Its runner controls Docker on its host.
- Give ARTEX its own database, network and AI key, and no access to defensive data or credentials.
- Reach ARTEX only through `defensive/internal/artex`. Never import its Go packages.
- Treat everything ARTEX returns as untrusted, because a target can influence it.
- Test only systems you own or have written permission to test.
- Turn off Turbo and turn on target approval for every ARTEX task. In v0.7.2, tasks created through its API approve their own requests unless told otherwise.
- Never edit files in `offensive/`.

### Upgrades

A daily check looks for a new ARTEX release and opens a pull request listing what changed. Merging approves the upgrade. To decline, close the pull request and keep its branch, which stops the same release being proposed again.

For the check to open pull requests, turn on **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**. Without it, the check opens an issue with a link instead.

GitHub may not run CI by itself on pull requests opened by the check. The check verifies the pin before it opens one.

### Defensive backlog

ARTEX's code stays at the approved release, but the backlog follows its main branch. Every Monday, Wednesday and Friday, a check looks for new features in ARTEX's attack code and opens an issue for each, labelled `defensive-backlog`. It never runs ARTEX. The first run looks back three days.

To collect the issues on a board:

1. Create a [GitHub project](https://github.com/users/sjgmdcx/projects) with the Board layout.
2. In the project, open the menu and choose **Workflows**, then **Auto-add to project**.
3. Choose **Edit**, select this repository, set the filter to `is:issue label:defensive-backlog`, then choose **Save and turn on workflow**.

Numbered issues are our own features, in build order. Issues from the feed start with `Check defences:` and come after them. To see that order on the board, open **View > Sort** and choose **Title**.

Set up the board before the first run, because GitHub does not add existing issues. To run the check straight away, open **Actions > ARTEX backlog feed > Run workflow**.

A code agent can work from these issues. Its rules are in [AGENTS.md](AGENTS.md).

### Threat reports

Threat actors modify ARTEX, and most of their versions are private. A second check, also on Monday, Wednesday and Friday, reads published security reports and lists new ones in a `Check threat reports:` issue. What is known so far, and what this can't see, is in [defensive/intel](defensive/intel/README.md).

### Public ARTEX forks

On Monday at 07:23 UTC, a watch lists public forks of ARTEX that were pushed to in the last 90 days, and that are new or have a new commit since the last report. It names the changed files and links to the comparison on GitHub. The last report is stored at the end of the issue, so the next one compares against it. It reads names, commit IDs and file names through the GitHub API only. No fork is cloned, downloaded, built or run, and no file's contents are read. It covers the newest 500 forks by creation date, and lists at most 60 changes per report; the rest come up in the next report. A person reads the changes and, where a source says so, adds a name to the signature pack in `defensive/internal/detect/marks.go`.

## Licence

[AGPL-3.0](LICENSE). ARTEX is AGPL-3.0 and keeps its own notices. The fonts in `src/brand/fonts` use the SIL Open Font Licence.
