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
| `docs/architecture/render.cjs` | Source for the architecture diagrams |
| `docs/architecture/*.png` | Architecture diagrams, redrawn by a workflow on `main` |
| `docs/console/*.webp` | Console screenshots, light and dark |
| `defensive/intel/scorecard.md` | Latest detection scorecard result |
| `defensive/intel/README.md` | Notes on threat intelligence |
| `defensive/intel/actor-features.md` | Features that threat actors added to ARTEX forks |
| `defensive/intel/variants.md` | Known ARTEX variants |
| `defensive/internal/detect/callback.go` | Rule for a name a web request carried, looked up or connected to afterwards (T1190) |
| `defensive/internal/detect/callback_test.go` | Made-up attack and ordinary traffic for the callback rule |
| `defensive/internal/store/naming_test.go` | Tests for whole-name matching in web requests |
| `defensive/internal/scorecard/testdata/` | Recorded cases and made-up ordinary traffic for the scorecard |
| `ARTEX_RELEASE` | The approved ARTEX release, read by the build and the pin check |
| `offensive/` | Submodule: our fork of ARTEX, pinned, never edited |
| `scripts/build.sh` | Builds the console and all binaries |
| `scripts/check-pin.sh` | Checks the ARTEX pin and the import ban |
| `scripts/lab.sh` | Runs and checks disposable lab targets |
| `.github/workflows/ci.yml` | CI checks on pull requests and `main` |
| `.github/workflows/artex-release.yml` | Proposes newer ARTEX releases |
| `.github/workflows/artex-backlog.yml` | Opens issues for new ARTEX attack features |
| `.github/workflows/threat-reports.yml` | Opens issues for new threat reports |
| `.github/workflows/diagrams.yml` | Redraws the diagrams on `main` |
| `src/brand/` | Banner, logo, EXXE mark, colour tokens and fonts |
