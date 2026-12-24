#!/usr/bin/env bash
# Prints a Markdown summary of what changed between two ARTEX commits.
# Usage: scripts/report-artex.sh <ARTEX clone> <old commit> <new commit>
#
# File names come from ARTEX, so they are only printed inside code blocks. The
# script reads the clone and never runs anything from it.
set -euo pipefail
repo=$1 old=$2 new=$3

changed() {
  local title=$1 limit=40 files count
  shift
  files=$(git -C "$repo" diff --name-status --no-renames "$old" "$new" -- "$@" | grep -v '_test\.go$' || true)
  count=$(grep -c . <<<"$files" || true)
  printf '\n### %s (%s)\n\n' "$title" "$count"
  if [[ $count == 0 ]]; then
    echo "No changes."
    return
  fi
  echo '~~~text'
  head -n "$limit" <<<"$files" | tr -d '~'
  if ((count > limit)); then echo "and $((count - limit)) more"; fi
  echo '~~~'
}

echo "$(git -C "$repo" rev-list --no-merges --count "$old..$new") commits, excluding merges. A = added, M = changed, D = removed."
printf '\n## New attack behaviour\n\nCompare these with your detections.\n'
changed "Skills" skills
changed "Agent tools" agent wire oob sourceintel
changed "Traffic tools" traffic
printf '\n## Safety review\n\nRead these before you approve.\n'
changed "Isolation, scope and approvals" sandbox intercept guard egress egress-guard hardening server/isolation.go server/sandbox.go
changed "Dependencies" go.mod web/package.json 'requirements*.lock'
changed "Containers, deployment and default settings" 'Dockerfile*' 'docker-compose*.yml' deploy .env.example config.example.json
changed "Database changes" db/migrations
changed "Install and build scripts" '*.sh' .github
