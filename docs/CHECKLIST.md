<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/brand/artexxetra-banner-on-dark.svg">
  <img src="../src/brand/artexxetra-banner-on-light.svg" alt="ARTEXXETRA" width="100%">
</picture>

# Definition of done

Every piece of work, whether a feature, a fix or a documentation change, is checked against these seven items before the next piece starts. The pull request template repeats them. Each item is either done, or marked not needed with a reason in the pull request body. The reason is read in review and repeated in the final report.

1. **Readme.** The root `README.md` and the readme of any affected folder are up to date, with the header banner. A feature appears in the readme's capability list, and its architecture section matches what is built.
2. **Architecture diagrams.** `docs/ARCHITECTURE.md` and `docs/architecture/render.cjs` reflect the change. A component that is added, removed or changed is drawn in the same pull request. Unbuilt parts are dashed. Run `node docs/architecture/render.cjs` to check that it draws.
3. **Docs.** Where affected, update `HOWTO.md` (what works today, and what is not built), `REFERENCE.md` (where each artifact lives), `MANIFEST.md` (every persistent file added, moved or deleted, with a one-line purpose), `STATUS.md` (the session changelog), `RUNBOOK.md` (how to run, test and check) and `PRD.md` (scope).
4. **Issue log.** The issue the work closes is closed by the merge (`Closes #N` in the pull request body), or commented with the pull request number if it stays open. New lab runs are raised as issues labelled `backlog` and `lab-run`, then closed as not planned, so that they sit on the project board and not in the issue list.
5. **Project backlog.** The project board and the one feature list are updated. Sessions cannot edit the GitHub project board. Where a move is needed, the pull request body lists the exact moves for Simon.
6. **Child repos.** Any new repository is recorded in `REFERENCE.md` and `MANIFEST.md`, and has the same banner, docs set and rules. Changes in existing child repositories are recorded in `STATUS.md` with their pull request links.
7. **Clean-up.** Temporary files are removed (scratch work stays in the git-ignored `/tmp`), and `git status` shows only intended production files and updated documentation.

## What CI checks

The job `Definition of done` in `.github/workflows/ci.yml` runs `scripts/check-done.sh` on every pull request. It fails when:

- a file is added, removed or renamed and `docs/MANIFEST.md` does not list it (or still lists a file that was removed);
- production code changes (`defensive/`, `src/`, `scripts/`, `deploy/`, `.github/workflows/`, not counting tests) and `docs/STATUS.md` is not changed;
- a component is added or removed and neither `docs/architecture/render.cjs` nor `README.md` changes;
- the pull request body does not tick or mark as not needed each of the seven items.

CI checks that the updates were made. It does not check that they are correct. The reviewer does that.

## Marking an item

In the pull request body, tick the item, or mark it as not needed with a reason on one line:

```
- [x] 1. Readme
- [ ] 2. Architecture diagrams
Not needed for 2: this change adds a test only and no component.
```

Items 4 and 5 depend on the board and on GitHub issues, which CI cannot see. Tick them only after checking them by hand.
