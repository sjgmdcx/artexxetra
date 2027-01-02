<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Architecture

The diagrams are in [architecture/](architecture/) and in the README's Architecture section. Their source is [docs/architecture/render.cjs](architecture/render.cjs). This file describes the same design in text, and it must change in the same pull request as the diagrams.

## Layout

| Path | Role |
| --- | --- |
| `offensive/` | Git submodule of our fork of ARTEX, pinned to the release in `ARTEX_RELEASE` (v0.7.2). Never edited. |
| `defensive/` | Go module, `github.com/sjgmdcx/artexxetra/defensive`, Go 1.26. Standard library and a few modules, including `modernc.org/sqlite`. |
| `defensive/cmd/` | Five binaries and one report tool, described below. |
| `defensive/internal/` | Packages for each source, detection and response. |
| `src/` | React console (Vite, TypeScript). Screens are in `src/areas/` and `src/screens/`. |
| `scripts/` | Build, pin check, lab, evidence collection and response scripts. |
| `.github/workflows/` | CI, release check, backlog feed, threat report watch and diagram redraw. |
| `docs/` | Architecture drawings, console screenshots and this documentation. |

## Binaries

| Binary | Source | Purpose |
| --- | --- | --- |
| `artexxetra` | `defensive/cmd/artexxetra` | The service. Serves the API and the console, reads logs, runs detection and response. Also holds the subcommands for imports, scorecard, hunting and blockers. |
| `artexxetra-collect` | `defensive/cmd/artexxetra-collect` | Host collector. Reads logs on a machine and sends them to the service. |
| `artexxetra-adb` | `defensive/cmd/artexxetra-adb` | Records ADB commands sent to Android phones, in front of the ADB server, and writes the device log. |
| `artexxetra-waf` | `defensive/cmd/artexxetra-waf` | Web firewall in front of an application. Flags or refuses attacks. |
| `artexxetra-enforce` | `defensive/cmd/artexxetra-enforce` | Enforcement agent. Applies blocks and containment on a machine. |
| `artexxetra-identity` | `defensive/cmd/artexxetra-identity` | Identity connector. Revokes identities when a person asks. |
| `report-watch` | `defensive/cmd/report-watch` | Reads threat report feeds for the watch workflow. |
| `fork-watch` | `defensive/cmd/fork-watch` | Lists active public ARTEX forks that are new or changed, from the GitHub API only. |

## Data flow

1. Sources send or are read: web and application logs, host and Windows logs, firewall and network sensor logs, cloud, directory, database and AI application logs, honeypots.
2. Each source has a parser package in `defensive/internal/` (for example `weblog`, `hostlog`, `netlog`, `cloudlog`). Parsers mask sensitive text with `mask` where they read it.
3. Events are stored in a local SQLite database under `data/` (`store`).
4. `detect` runs 117 built-in rules and any imported Sigma rules (`sigma`) over the events. Alerts are linked into attacks (`attack`, `story`, `triage`).
5. A person may ask for an opinion on an alert from a model (`triage`). This is off unless `-triage-model` is set, and it needs an API key.
6. Responses (`respond`, `block`, `enforce`, `identity`, `gate`) run only when a person decides, or when a rule a person has allowed acts. Blocks go to the enforcement agent, the firewall script or CrowdSec blockers.
7. Notifications go out through `notify`.
8. The scorecard (`scorecard`) replays recorded cases through the same parsers and rules in a temporary database.

## Offensive side

ARTEX is a separate service. Its code is never imported. `defensive/internal/artex` is the only route to it, and it is optional: the console runs without ARTEX. The address comes from `-artex-url` or the `ARTEXXETRA_ARTEX_URL` variable, and is empty when neither is set. `scripts/check-pin.sh` enforces the pin and the import ban. With `-artex-runs` the service also holds the operator token, and can start, stop and import runs; without that flag it never holds the token.

The lab script (`scripts/lab.sh`) runs a disposable vulnerable target from CVE-Bench and records whether an attack reached its goal. A person runs the attacker.

## Network and access

- `scripts/serve.sh` runs Caddy in Docker (`deploy/Caddyfile`) for HTTPS on ports 443 and 80. Caddy forwards to the service on `127.0.0.1:8080`, so the plain port is never exposed beyond the machine.
- The console and API listen on `127.0.0.1:8080` by default. Without `-oidc-issuer` there is no sign-in, so they stay on this machine. With it, people sign in with OpenID Connect and hold roles from the database. A second factor (a passkey, or an authenticator app) is asked for after the provider signs the person in. Factors are kept in the `factors` table; an app secret is sealed with a key derived from the trail key. Passkeys use the `go-webauthn` library, with the relying party ID taken from the redirect address.
- Log intake from other machines is off unless `-intake-addr` is given, and it uses TLS with a certificate and key the operator supplies.
- The agent gate (`-gate-addr`) is off unless set.

## Workflows

| Workflow | Writes |
| --- | --- |
| CI (`ci.yml`) | Nothing |
| ARTEX release check (`artex-release.yml`), daily 06:17 UTC | Branches, pull requests, issues |
| ARTEX backlog feed (`artex-backlog.yml`), Monday, Wednesday, Friday 06:43 UTC | Issues |
| Threat report watch (`threat-reports.yml`), Monday, Wednesday, Friday 06:53 UTC | Issues |
| Fork watch (`fork-watch.yml`), Monday 07:23 UTC | Issues |
| Redraw diagrams (`diagrams.yml`) | Pictures on `main` |

None of them runs ARTEX.

## Data

- `data/`: runtime database and collected data. Git-ignored.
- `var/`: lab results and other runtime files. Git-ignored.
- `bin/` and `dist/`: build output. Git-ignored.
- `defensive/intel/`: threat intelligence notes and the scorecard result, committed.
- `defensive/internal/scorecard/testdata/`: recorded cases and made-up ordinary traffic used by the scorecard, committed.

## Known gaps

Nothing is deployed. The EXXE assistant is not built. Sign-in and roles are built and tested with a fake provider only. The rules have not been proven on a live ARTEX run. See [HOWTO.md](HOWTO.md) for the full list of what is not built.
