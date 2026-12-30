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

## Next

- Lab run for starting a run from the console (issue 135), tracked as a `lab-run` issue.
- Work the `defensive-backlog` issues in title order, one per pull request, as [AGENTS.md](../AGENTS.md) describes.
- A person runs the lab tests. Each one is tracked as a `lab-run` issue, parked with the `backlog` label.
- The 73 parked issues (48 lab runs, 25 features) carry the `backlog` label. Closing them waits until the project board has been checked.
- Sign-in and roles (issue 134) are not started.

## Changelog

### 2026-12-30

- Added starting ARTEX runs from the console (issue 135), behind `-artex-runs`. The service creates each task with Turbo off and the target gate on, adds the targets as approved scope, pauses at the time limit, and imports the run when ARTEX reports it stopped. Tested against a stand-in ARTEX only.
- Added the project documentation set and hygiene rules, as the project standard requires.
- Added `/tmp/` to `.gitignore`.
- Checked the pin, built the service and reran the scorecard before writing the runbook.
