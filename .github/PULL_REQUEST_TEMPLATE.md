## What this changes

<!-- One feature or one fix per pull request. Say which capability it adds or changes. -->

Closes #

## Definition of done

Tick each item, or mark it `Not needed for <n>: <reason>` on its own line. CI checks these marks. See [docs/CHECKLIST.md](../docs/CHECKLIST.md).

- [ ] 1. Readme
- [ ] 2. Architecture diagrams
- [ ] 3. Docs (HOWTO, REFERENCE, MANIFEST, STATUS, RUNBOOK, PRD)
- [ ] 4. Issue log (closed by this merge, or commented with this pull request, and new lab runs raised as `backlog` and `lab-run`)
- [ ] 5. Project backlog (board and feature list updated, or the exact moves listed for Simon)
- [ ] 6. Child repos (recorded in REFERENCE and MANIFEST, or not needed)
- [ ] 7. Clean-up (no temporary files, `git status` checked)

## Checks run

- [ ] `scripts/check-pin.sh`
- [ ] `scripts/build.sh`
- [ ] `go vet ./...` and `go test -race ./...` in `defensive/`
