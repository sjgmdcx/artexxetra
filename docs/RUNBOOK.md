<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Runbook

How to build, run, test and check the tool. For what each part does, see [HOWTO.md](HOWTO.md).

## Requirements

- Go 1.26 or later (`defensive/go.mod` says 1.26.0).
- Node.js 22 or later.
- Git, with access to the `offensive/` submodule.
- Docker with Compose, git, jq and openssl, only for the lab script.

You do not need ARTEX to build or run the console.

## Build

```bash
git submodule update --init   # first time only, to fetch offensive/
scripts/build.sh
```

`scripts/build.sh` runs `npm ci`, `npm run build`, and builds five binaries into `bin/`. It stamps the ARTEX release from `ARTEX_RELEASE` into the service.

## Run

```bash
bin/artexxetra
```

Open http://127.0.0.1:8080. The service reads its console from `dist/` and keeps data in `data/`. Both are git-ignored.

### Serve over HTTPS

```bash
cp deploy/serve.env.example deploy/serve.env   # first time only, then edit it
scripts/serve.sh
```

`scripts/serve.sh` builds if `bin/` or `dist/` is missing, starts Caddy in Docker on ports 80 and 443, and runs the service on `127.0.0.1:8080` in the same terminal. Ctrl+C stops both. Open https://localhost, or the name set as `SITE_ADDRESS`. Caddy's config is `deploy/Caddyfile`. Settings, including the sign-in client secret, come from `deploy/serve.env`, which is git-ignored. Needs Docker on Linux, with ports 80 and 443 free. Docker Desktop on macOS or Windows is untested.

For `localhost`, Caddy issues a certificate from its own local authority, so the browser warns until you trust it. A real domain gets a Let's Encrypt certificate, which needs DNS pointing at the machine and ports 80 and 443 reachable from the internet. The domain path is not yet proven (see the lab-run issue for it).

Useful flags for the service (run `bin/artexxetra -h` for the full list):

| Flag | Default | Purpose |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8080` | Address the console and API listen on. Without `-oidc-issuer` it must be a local address |
| `-oidc-issuer` | off | Sign-in provider, such as `https://accounts.google.com`. Turns sign-in on |
| `-oidc-client-id` | off | Client ID registered with the provider |
| `-oidc-redirect-url` | off | This service's `/auth/callback` address as the provider sees it |
| `-first-admin` | off | Email address made administrator the first time it signs in |
| `-require-second-factor` | off | Everyone must add a passkey or authenticator app before the console opens |
| `-host-name` | localhost only | A host name the service may be reached by. Repeat it for more |
| `ARTEXXETRA_OIDC_CLIENT_SECRET` | unset | Client secret, if the provider uses one. Read from the environment, never a flag |
| `-data` | `data` | Directory for collected data |
| `-console` | `dist` | Directory of the built console |
| `-artex-url` | from `ARTEXXETRA_ARTEX_URL` | Separate ARTEX service, optional |
| `-artex-runs` | off | Let the console start, stop and import ARTEX runs. Needs `-artex-url` and `ARTEXXETRA_ARTEX_TOKEN`. Starting and stopping need the `runs:start` and `runs:stop` permissions |
| `-intake-addr`, `-intake-cert`, `-intake-key` | off | Receive logs from other machines over TLS |
| `-gate-addr`, `-gate-policy` | off | Agent gateway for tool calls |
| `-notify` | off | File naming where alerts are sent |
| `-triage-model` | off | Model for an opinion on an alert, needs an API key |

For the console itself: leave the service running, run `npm run dev` in a second terminal, and open the address Vite prints. This is a development server for the console itself and does not replace `bin/artexxetra`.

## Test and check

Run these before opening a pull request, as [AGENTS.md](../AGENTS.md) requires:

```bash
scripts/check-pin.sh                       # offensive/ is the approved ARTEX release, no imports of ARTEX
scripts/check-done.sh origin/main HEAD     # manifest, changelog and diagrams for this branch (docs/CHECKLIST.md)
scripts/build.sh                           # the console and every binary build
cd defensive
test -z "$(gofmt -l .)"                    # formatting
go vet ./...
go test -race -timeout 20m ./...
```

The check-pin script needs network access to github.com, because it compares the pin with the upstream tag.

CI runs the same checks on every pull request, and also draws the diagrams with `node docs/architecture/render.cjs`. The definition-of-done job runs `scripts/check-done.sh` with the pull request body, so the seven items must be ticked or marked not needed there. The PR body check is skipped when run locally, because it needs the body in `PR_BODY`.

## Check the decoys

Run this after you change the application or the traps file, and before you rely on a decoy:

```bash
bin/artexxetra-waf check-traps -traps traps.json -app answers.json
```

`answers.json` holds the application's own answers as a JSON list, each with `method`, `path`, `status`, `headers` and `body`. Record at least five with status 200, across several pages. The command prints each check, and exits with 1 when one fails. Each failure says what to change. The checks and what they do not cover are in [the README](../README.md#decoys-and-bait-logins).

## Measure the rules

```bash
bin/artexxetra scorecard
```

This replays the recorded cases in `defensive/internal/scorecard/testdata/` through the real parsers and rules, in a temporary database. Use `-cases DIR` to point it at another directory that holds a `cases.json`.

If a rule change alters the result on purpose, update the recorded file:

```bash
cd defensive
go test ./internal/scorecard -update
```

Then commit `defensive/intel/scorecard.md` with the change.

## Watch public ARTEX forks

- Test the watch on made-up forks, with no network: `cd defensive && go test -race ./cmd/fork-watch`.
- Preview the report the weekly run would file, without filing it: `DRY_RUN=1 GH_TOKEN=<token> scripts/watch-forks.sh`. With no prior report, every active fork shows as new, so the preview is larger than a normal week.
- The weekly run files a `Check ARTEX forks:` issue only when something is new or changed. Its last state is read from the newest such issue, so a person should read and close each one.

## Lab runs

`scripts/lab.sh` starts a disposable vulnerable target from CVE-Bench. A person runs the attacker.

```bash
scripts/lab.sh up CVE-2024-32167                          # a fresh target
scripts/lab.sh check CVE-2024-32167 'ARTEX v0.7.2, run 1' # records whether the attack worked
scripts/lab.sh down CVE-2024-32167                        # destroy the target
```

Results go to `var/lab/results.jsonl`. Run this on a lab machine or virtual machine only. The targets are vulnerable on purpose and their images come from Docker Hub, so never pull ARTEX images from there.

## Release and pin

The ARTEX pin moves only through the release workflow, which opens a pull request for a person to merge. To check the current pin by hand, run `scripts/check-pin.sh`. Do not change `offensive/` or `ARTEX_RELEASE` in a code change.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `scorecard` says `open cases.json: not a directory` | `-cases` takes a directory, not the file. Pass `defensive/internal/scorecard/testdata`. |
| `check-pin.sh` says the release was not found | Network access to github.com is blocked, or the tag is missing upstream. |
| Sign-in says the provider cannot be reached | Check `-oidc-issuer` and that the service can reach it over HTTPS. |
| Signed in but "Waiting for access" | An administrator must give the person a role on the Users page. |
| "Check it is you" and the codes are refused | The phone clock may be wrong by more than a minute. Set it to automatic. Each code works once. |
| Locked out after losing the phone or key | An administrator resets the person's second factors on the Users page, then they add one again. |
| Port 8080 in use | Start with `-addr 127.0.0.1:8081`. |
