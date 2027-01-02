#!/usr/bin/env bash
# Opens one backlog issue listing public forks of ARTEX that are active and new or
# changed since the last issue. The last issue keeps the record. Reads the GitHub
# API only. Set DRY_RUN=1 to print the report without filing it.
set -euo pipefail
cd "$(dirname "$0")/.."
label=defensive-backlog
prefix="Check ARTEX forks:"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

: >"$work/last"
if [[ -z ${DRY_RUN:-} ]]; then
  gh issue list --state all --label "$label" --search "\"$prefix\" in:title" --limit 1 \
    --json body --jq '.[0].body // ""' >"$work/last"
fi

(cd defensive && go run ./cmd/fork-watch) <"$work/last" >"$work/body.md" 2>"$work/status" || {
  cat "$work/status" >&2
  exit 1
}
cat "$work/status" >&2

if [[ ! -s $work/body.md ]]; then
  echo "No new or changed forks."
  exit 0
fi

title="$prefix $(date -u +%F)"
{
  cat "$work/body.md"
  cat <<'T'

For each fork:

- Read its changed files on GitHub, without running anything from it
- Add any new name or behaviour to `defensive/intel/`, with its source
- Add a signature name to `defensive/internal/detect/marks.go` only when a source says ARTEX uses it
- Open an issue for anything we can't detect
T
} >"$work/issue.md"

if [[ -n ${DRY_RUN:-} ]]; then
  printf '=== %s\n' "$title"
  cat "$work/issue.md"
else
  gh label create "$label" --force --color E0001F --description "Defensive work, added to the project board" >/dev/null
  gh issue create --title "$title" --label "$label" --body-file "$work/issue.md"
fi
