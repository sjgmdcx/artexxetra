<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Manifest

Every persistent file the project creates, moves or deletes is listed here, with a one-line purpose. Update this file in the same change. The index of artifacts by kind is [REFERENCE.md](REFERENCE.md).

| Path | Purpose |
| --- | --- |
| `CLAUDE.md` | Working rules for Claude sessions in this repository |
| `.gitignore` | Ignores build output, data, secrets and the `/tmp` scratch folder |
| `AGENTS.md` | Rules for code agents working the defensive backlog |
| `README.md` | Project readme, the detailed guide to every capability |
| `docs/PRD.md` | Scope, requirements and success measures |
| `docs/ARCHITECTURE.md` | Layout, binaries, data flow and workflows in text |
| `docs/RUNBOOK.md` | How to build, run, test and check |
| `docs/HOWTO.md` | What the tool can do today, and what is not built |
| `docs/REFERENCE.md` | Index of every artifact |
| `docs/MANIFEST.md` | This registry |
| `docs/STATUS.md` | Session changelog and next steps |
| `docs/CHECKLIST.md` | Definition of done: the seven items checked before the next feature, and what CI checks |
| `docs/architecture/render.cjs` | Source for the architecture diagrams |
| `docs/architecture/*.png` | Architecture diagrams, redrawn by a workflow on `main` |
| `docs/console/*.webp` | Console screenshots, light and dark |
| `defensive/intel/scorecard.md` | Latest detection scorecard result |
| `defensive/intel/README.md` | Notes on threat intelligence |
| `defensive/intel/actor-features.md` | Features that threat actors added to ARTEX forks |
| `defensive/intel/variants.md` | Known ARTEX variants |
| `defensive/cmd/fork-watch/main.go` | Lists active public forks of ARTEX that are new or changed, from the GitHub API only (names, commits and file names) |
| `defensive/cmd/fork-watch/main_test.go` | Tests the fork watch on made-up forks, with no network |
| `scripts/watch-forks.sh` | Files the weekly `Check ARTEX forks:` issue, or previews it with `DRY_RUN` |
| `defensive/internal/cloudlog/azure.go` | Reads one Azure Activity log record (`-azure-log`, `/intake/azure`) |
| `defensive/internal/cloudlog/azure_test.go` | Tests for the Azure Activity log reader, on made-up records |
| `defensive/internal/cloudlog/gcp.go` | Reads one Google Cloud audit log entry (`-gcp-log`, `/intake/gcp`) |
| `defensive/internal/cloudlog/gcp_test.go` | Tests for the Google Cloud audit log reader, on made-up entries |
| `defensive/internal/detect/callback.go` | Rule for a name a web request carried, looked up or connected to afterwards (T1190) |
| `defensive/internal/detect/callback_test.go` | Made-up attack and ordinary traffic for the callback rule |
| `defensive/internal/detect/disguise.go` | Rule for automation posing as a browser: rotating User-Agents with no page files or even pacing (T1595), and its practice traffic |
| `defensive/internal/detect/disguise_test.go` | Made-up scripts and browsers, API clients and health checks for the disguise rule |
| `defensive/internal/store/naming_test.go` | Tests for whole-name matching in web requests |
| `defensive/internal/devicelog/parse.go` | Reads ADB commands sent to Android devices, one JSON line each, and sorts them by what they asked for |
| `defensive/internal/devicelog/parse_test.go` | Tests the ADB command sorting, masking and refusals on made-up lines |
| `defensive/internal/detect/device.go` | Seven rules for a phone taken over through ADB (T1516, T1513, T1404, T1636, T1476, T1453) |
| `defensive/internal/detect/device_test.go` | Made-up takeover and developer traffic for the phone rules |
| `defensive/internal/adbrec/recorder.go` | Stands in front of the ADB server, writes each device command as a device-log line and passes the traffic on |
| `defensive/internal/adbrec/recorder_test.go` | Tests the recorder against a fake ADB server on made-up traffic |
| `defensive/cmd/artexxetra-adb/main.go` | Command that runs the ADB recorder (`-listen`, `-upstream`, `-log`) |
| `defensive/internal/runner/` | Starts, watches and imports ARTEX runs from the console, used only with `-artex-runs` |
| `defensive/internal/scorecard/testdata/` | Recorded cases and made-up ordinary traffic for the scorecard |
| `ARTEX_RELEASE` | The approved ARTEX release, read by the build and the pin check |
| `offensive/` | Submodule: our fork of ARTEX, pinned, never edited |
| `scripts/build.sh` | Builds the console and all binaries |
| `scripts/serve.sh` | Starts the service behind Caddy over HTTPS with one command |
| `deploy/Caddyfile` | Caddy config: HTTPS on the site name, forwarding to the service on 127.0.0.1:8080 |
| `deploy/serve.env.example` | Template for the settings `scripts/serve.sh` reads |
| `scripts/check-pin.sh` | Checks the ARTEX pin and the import ban |
| `scripts/check-done.sh` | Checks the manifest, changelog, diagram and pull request checklist against the definition of done |
| `.github/PULL_REQUEST_TEMPLATE.md` | Pull request template with the seven definition-of-done items |
| `scripts/lab.sh` | Runs and checks disposable lab targets |
| `.github/workflows/ci.yml` | CI checks on pull requests and `main` |
| `.github/workflows/artex-release.yml` | Proposes newer ARTEX releases |
| `.github/workflows/artex-backlog.yml` | Opens issues for new ARTEX attack features |
| `.github/workflows/threat-reports.yml` | Opens issues for new threat reports |
| `.github/workflows/fork-watch.yml` | Opens issues for changed public ARTEX forks, weekly |
| `.github/workflows/diagrams.yml` | Redraws the diagrams on `main` |
| `src/brand/` | Banner, logo, EXXE mark, colour tokens and fonts |
| `defensive/internal/access/access.go` | Permissions, the fixed policies, and the role and name rules |
| `defensive/internal/access/access_test.go` | Tests that roles grant only what their policies allow |
| `defensive/internal/store/access.go` | Identities, roles, groups and machine tokens, and the last-administrator guard |
| `defensive/internal/store/access_test.go` | Tests for sign-in identities, group roles, disabling and the last administrator |
| `defensive/internal/httpapi/auth.go` | OpenID Connect sign-in, sessions, role switching and the permission guard |
| `defensive/internal/httpapi/factors.go` | Second factors: passkey and app sign-in, and the account routes to add, remove and reset them |
| `defensive/internal/httpapi/factors_test.go` | Tests app codes at sign-in and set-up, the wrong-code limit, required factors and the admin reset |
| `defensive/internal/store/factors.go` | Stores passkeys and sealed app secrets, and records factor changes in the trail |
| `defensive/internal/factor/totp.go` | RFC 6238 codes for authenticator apps |
| `defensive/internal/factor/totp_test.go` | Tests app codes against the RFC 6238 vectors |
| `src/shell/Factors.tsx` | Console screens: second factor at sign-in, enrolment when required, and Your account factors |
| `src/shell/passkeys.ts` | Browser side of passkeys: converts WebAuthn options and answers |
| `defensive/internal/httpapi/auth_test.go` | Tests sign-in against a fake provider and refused tokens, and each route's permission |
| `defensive/internal/httpapi/access.go` | API for the Users, Roles and Groups sections |
| `defensive/cmd/artexxetra/machines.go` | The `machine-token` command that gives a firewall its token |
| `src/shell/Gate.tsx` | Shows the sign-in or waiting page until someone holds a role |
| `src/shell/session.ts` | Who the console is talking to, and its permissions |
| `src/areas/Access.tsx` | Your account, Users, Roles, Groups and Policies screens |
| `defensive/internal/waf/trap_check.go` | The decoy self-test: compares the decoys with the application's own answers |
| `defensive/internal/waf/trap_check_test.go` | Tests the decoy self-test on made-up answers |
