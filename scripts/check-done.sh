#!/usr/bin/env bash
# Checks the definition of done in docs/CHECKLIST.md for one change.
#
#   scripts/check-done.sh [base] [head]      (defaults: origin/main HEAD)
#
# Set PR_BODY to also check the seven ticks or "Not needed" lines in a pull
# request body. CI runs it on every pull request. This checks that the
# updates were made, not that they are right; the reviewer does that.
set -euo pipefail
cd "$(dirname "$0")/.."

base=${1:-origin/main}
head=${2:-HEAD}
manifest=docs/MANIFEST.md
fail=0
problem() { echo "FAILED: $*" >&2; fail=1; }

# Paths named in the first column of the manifest at head: a file, a folder
# ending in /, or a glob such as docs/architecture/*.png.
mapfile -t listed_tokens < <(git show "$head:$manifest" | grep -oE '^\| `[^`]+`' | sed -E 's/^\| `//; s/`$//')
is_listed() {
  local path=$1 token
  for token in "${listed_tokens[@]}"; do
    case $token in
      */) [[ $path == "$token"* ]] && return 0 ;;
      *) [[ $path == $token ]] && return 0 ;;
    esac
  done
  return 1
}

# Production code: a change here should come with a changelog entry.
is_production() {
  [[ $1 =~ ^(defensive/|src/|scripts/|deploy/|\.github/workflows/) ]] || return 1
  [[ $1 =~ _test\.go$ || $1 == */testdata/* || $1 == *.md ]] && return 1
  return 0
}

# Components: a non-test file that is a log source, a rule group, a console
# page, a command, a script, a workflow or a place where something runs.
is_component() {
  [[ $1 =~ _test\.go$ || $1 == */testdata/* ]] && return 1
  [[ $1 =~ ^defensive/(internal|cmd)/ || $1 =~ ^src/(areas|shell|screens)/ ]] && return 0
  [[ $1 =~ ^(scripts/[^/]+\.sh|deploy/|\.github/workflows/) ]] && return 0
  return 1
}

changed=()
added_or_deleted=()
statuses=$(git diff --name-status -M "$base...$head")
while IFS=$'\t' read -r status first second; do
  [[ -z $status ]] && continue
  case $status in
    A) added_or_deleted+=("A $first"); changed+=("$first") ;;
    D) added_or_deleted+=("D $first"); changed+=("$first") ;;
    R*) added_or_deleted+=("D $first" "A $second"); changed+=("$first" "$second") ;;
    *) changed+=("${second:-$first}") ;;
  esac
done <<< "$statuses"

# 1. Manifest coverage: every added file is listed, every removed file is not.
for entry in "${added_or_deleted[@]}"; do
  kind=${entry%% *}
  path=${entry#* }
  [[ $path == "$manifest" ]] && continue
  if [[ $kind == A ]] && ! is_listed "$path"; then
    problem "$path is new but $manifest does not list it"
  fi
  if [[ $kind == D ]] && is_listed "$path"; then
    problem "$path was removed but $manifest still lists it"
  fi
done

# 2. Changelog: production code changes come with a docs/STATUS.md entry.
production=0
for path in "${changed[@]}"; do
  is_production "$path" && production=1
done
if (( production )) && ! printf '%s\n' "${changed[@]}" | grep -qx 'docs/STATUS.md'; then
  problem "production code changed but docs/STATUS.md was not updated"
fi

# 3. Diagrams or docs: a changed component comes with a diagram or docs update.
component=0
for path in "${changed[@]}"; do
  is_component "$path" && component=1
done
if (( component )) && ! printf '%s\n' "${changed[@]}" | grep -qxE 'docs/architecture/render\.cjs|README\.md|docs/ARCHITECTURE\.md'; then
  problem "a component changed but neither docs/architecture/render.cjs, README.md nor docs/ARCHITECTURE.md was updated"
fi

# 4. Pull request body: each of the seven items is ticked or marked not needed.
if [[ -n ${PR_BODY+set} ]]; then
  body=$(printf '%s' "$PR_BODY" | tr -d '\r')
  for n in 1 2 3 4 5 6 7; do
    if ! grep -qE "^- \[[xX]\] $n\. " <<< "$body" && ! grep -qE "^(- )?Not needed for $n: .+" <<< "$body"; then
      problem "pull request body does not tick item $n or mark it 'Not needed for $n: <reason>'"
    fi
  done
else
  echo "Skipping the pull request body check: PR_BODY is not set."
fi

if (( fail )); then
  exit 1
fi
echo "Definition of done: all checks passed for $base...$head."
