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

- Work the `defensive-backlog` issues in title order, one per pull request, as [AGENTS.md](../AGENTS.md) describes.
- A person runs the lab tests. Each one is tracked as a `lab-run` issue, parked with the `backlog` label.
- The 73 parked issues (48 lab runs, 25 features) carry the `backlog` label. Closing them waits until the project board has been checked.
- Sign-in and roles (issue 134) are not started.

## Changelog

### 2026-12-30

- Issue 138: quote checks now also judge number sums (`7`, `7-`, `7-0`). Added the batch rule for several altered values in one request and the doubling-delay rule. Response time is read from the JSON web log as `elapsedMs`. Two rules added, 98 in all.
- Added the project documentation set and hygiene rules, as the project standard requires.
- Added `/tmp/` to `.gitignore`.
- Checked the pin, built the service and reran the scorecard before writing the runbook.
