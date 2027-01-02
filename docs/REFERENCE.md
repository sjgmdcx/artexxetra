<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Reference: where every artifact is

This is the index of everything the project produces. The registry of persistent files, with a line on each, is [MANIFEST.md](MANIFEST.md).

## Documentation

| Artifact | Path |
| --- | --- |
| Project readme | [README.md](../README.md) |
| Rules for code agents | [AGENTS.md](../AGENTS.md) |
| Working rules for Claude | [CLAUDE.md](../CLAUDE.md) |
| Scope and features | [docs/PRD.md](PRD.md) |
| Architecture | [docs/ARCHITECTURE.md](ARCHITECTURE.md) |
| Run, test and check | [docs/RUNBOOK.md](RUNBOOK.md) |
| How to use the tool | [docs/HOWTO.md](HOWTO.md) |
| This index | [docs/REFERENCE.md](REFERENCE.md) |
| Persistent file registry | [docs/MANIFEST.md](MANIFEST.md) |
| Status and changelog | [docs/STATUS.md](STATUS.md) |
| Definition of done, checked before the next feature | [docs/CHECKLIST.md](CHECKLIST.md) |

## Diagrams

| Artifact | Path |
| --- | --- |
| Overview | [docs/architecture/1-overview.png](architecture/1-overview.png) |
| Inside Defensive | [docs/architecture/2-defensive.png](architecture/2-defensive.png) |
| Automation | [docs/architecture/3-automation.png](architecture/3-automation.png) |
| Deployment (planned) | [docs/architecture/4-deployment.png](architecture/4-deployment.png) |
| Diagram source | [docs/architecture/render.cjs](architecture/render.cjs) |

The diagrams are redrawn by [diagrams.yml](../.github/workflows/diagrams.yml) on `main`.

## Sign-in and access

| Artifact | Path |
| --- | --- |
| Permissions, fixed policies and the role rules | [defensive/internal/access/access.go](../defensive/internal/access/access.go) |
| Identities, roles, groups and machine tokens in the database | [defensive/internal/store/access.go](../defensive/internal/store/access.go) |
| OpenID Connect sign-in, sessions and the permission guard | [defensive/internal/httpapi/auth.go](../defensive/internal/httpapi/auth.go) |
| Second factors: passkeys, app codes and their routes | [defensive/internal/httpapi/factors.go](../defensive/internal/httpapi/factors.go) |
| Second factor storage (passkeys, sealed app secrets) | [defensive/internal/store/factors.go](../defensive/internal/store/factors.go) |
| Authenticator app codes (RFC 6238) | [defensive/internal/factor/totp.go](../defensive/internal/factor/totp.go) |
| Users, roles and groups API | [defensive/internal/httpapi/access.go](../defensive/internal/httpapi/access.go) |
| Route permissions | [defensive/internal/httpapi/server.go](../defensive/internal/httpapi/server.go) |
| Machine token command | [defensive/cmd/artexxetra/machines.go](../defensive/cmd/artexxetra/machines.go) |
| Sign-in gate and session types in the console | [src/shell/Gate.tsx](../src/shell/Gate.tsx), [src/shell/session.ts](../src/shell/session.ts) |
| Your account, Users, Roles, Groups and Policies screens | [src/areas/Access.tsx](../src/areas/Access.tsx) |

## Console screenshots

Under [docs/console/](console/). Each screen has a light and a dark version, for example `attacks-light.webp` and `attacks-dark.webp`. The screens are `attacks`, `matched`, `offensive`, `overview`, `exxe`, `settings` and `settings-off`.

## Brand

| Artifact | Path |
| --- | --- |
| Banner, light and dark | [src/brand/artexxetra-banner-on-light.svg](../src/brand/artexxetra-banner-on-light.svg), [src/brand/artexxetra-banner-on-dark.svg](../src/brand/artexxetra-banner-on-dark.svg) |
| Logo, light and dark | [src/brand/artexxetra-main-on-light.svg](../src/brand/artexxetra-main-on-light.svg), [src/brand/artexxetra-main-on-dark.svg](../src/brand/artexxetra-main-on-dark.svg) |
| EXXE mark | [src/brand/exxe-on-light.svg](../src/brand/exxe-on-light.svg), [src/brand/exxe-on-dark.svg](../src/brand/exxe-on-dark.svg) |
| Colour tokens | [src/brand/tokens.css](../src/brand/tokens.css) |
| Fonts and licences | [src/brand/fonts.css](../src/brand/fonts.css) and [src/brand/fonts/](../src/brand/fonts/) |

## Detection and threat intelligence

| Artifact | Path |
| --- | --- |
| Detection scorecard (latest result) | [defensive/intel/scorecard.md](../defensive/intel/scorecard.md) |
| Recorded cases and their logs | [defensive/internal/scorecard/testdata/](../defensive/internal/scorecard/testdata/) |
| Threat intelligence notes | [defensive/intel/README.md](../defensive/intel/README.md) |
| Actor-added features in ARTEX forks | [defensive/intel/actor-features.md](../defensive/intel/actor-features.md) |
| ARTEX variants | [defensive/intel/variants.md](../defensive/intel/variants.md) |
| Decoy self-test (`artexxetra-waf check-traps`) | [defensive/internal/waf/trap_check.go](../defensive/internal/waf/trap_check.go) |
| Decoy rules (deception kit) | [defensive/internal/detect/decoy.go](../defensive/internal/detect/decoy.go) |
| Active Directory certificate abuse | [defensive/internal/detect/ad.go](../defensive/internal/detect/ad.go) |
| Android device watch rules | [defensive/internal/detect/device.go](../defensive/internal/detect/device.go) |
| ADB command reader | [defensive/internal/devicelog/parse.go](../defensive/internal/devicelog/parse.go) |
| ADB command recorder | [defensive/cmd/artexxetra-adb/main.go](../defensive/cmd/artexxetra-adb/main.go) |
| Azure and Google Cloud activity readers | [defensive/internal/cloudlog/](../defensive/internal/cloudlog/) |
| Public fork watch | [defensive/cmd/fork-watch](../defensive/cmd/fork-watch/), [scripts/watch-forks.sh](../scripts/watch-forks.sh), [fork-watch.yml](../.github/workflows/fork-watch.yml) |

## Offensive side

| Artifact | Path |
| --- | --- |
| ARTEX, pinned submodule | [offensive/](../offensive/) |
| Approved release | [ARTEX_RELEASE](../ARTEX_RELEASE) |
| Pin check | [scripts/check-pin.sh](../scripts/check-pin.sh) |
| Lab script | [scripts/lab.sh](../scripts/lab.sh) |

## Code and scripts

| Artifact | Path |
| --- | --- |
| Service and subcommands | [defensive/cmd/artexxetra/](../defensive/cmd/artexxetra/) |
| Other binaries | [defensive/cmd/](../defensive/cmd/) |
| Internal packages | [defensive/internal/](../defensive/internal/) |
| Console | [src/](../src/) |
| Build | [scripts/build.sh](../scripts/build.sh) |
| Definition-of-done check | [scripts/check-done.sh](../scripts/check-done.sh) |
| Pull request template | [.github/PULL_REQUEST_TEMPLATE.md](../.github/PULL_REQUEST_TEMPLATE.md) |
| HTTPS start | [scripts/serve.sh](../scripts/serve.sh) |
| HTTPS proxy config | [deploy/Caddyfile](../deploy/Caddyfile) |
| HTTPS settings template | [deploy/serve.env.example](../deploy/serve.env.example) |
| Collector and service files | [scripts/collector/](../scripts/collector/) |
| Tetragon policies | [scripts/tetragon/](../scripts/tetragon/) |

## GitHub

| Artifact | Where |
| --- | --- |
| Workflows | [.github/workflows/](../.github/workflows/) |
| Open backlog | Issues labelled `defensive-backlog` in the repository |
| Lab runs awaiting a person | Issues labelled `lab-run` and `backlog` |
| Parked backlog | Issues labelled `backlog`; code agents never take them |
| Project board | The GitHub Projects board that collects `defensive-backlog` issues |

## Off this repository

Some working papers, published pages and the project's shared folder are kept outside this public repository, because they hold planning notes. They are not listed here. Ask the project owner for the current location.
