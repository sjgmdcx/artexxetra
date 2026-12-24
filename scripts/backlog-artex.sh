#!/usr/bin/env bash
# Turns each new ARTEX release into issues for the defensive backlog: one review
# issue for the release and one issue for each attack skill it adds. A GitHub
# project picks them up by label. Set DRY_RUN=1 to print them instead.
#
# This runs for every release, approved or not, because attackers can use a
# release as soon as it is public. ARTEX's text is untrusted, so it is reduced to
# plain characters and only shown as code. Nothing from ARTEX is run.
set -euo pipefail
cd "$(dirname "$0")/.."

upstream=https://github.com/BaaRai/ARTEX
label=defensive-backlog
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

plain() { LC_ALL=C tr -cd '\n -~' | tr -d '`~' | cut -c "1-$1"; }
as_tasks() { sed 's/.*/- [ ] `&`/'; }
section() { # title, then the tasks on stdin
  local tasks
  tasks=$(cat)
  if [[ -n $tasks ]]; then printf '\n## %s\n\n%s\n' "$1" "$tasks"; fi
}

if [[ -n ${DRY_RUN:-} ]]; then
  : >"$work/titles"
else
  gh label create "$label" --force --color E0001F --description "Defensive work, added to the project board" >/dev/null
  gh issue list --state all --label "$label" --limit 5000 --json title --jq '.[].title' >"$work/titles"
fi

create() { # title, body file
  if grep -Fxq -- "$1" "$work/titles"; then return; fi
  if [[ -n ${DRY_RUN:-} ]]; then
    printf '\n=== %s\n' "$1"
    cat "$2"
  else
    gh issue create --title "$1" --label "$label" --body-file "$2"
  fi
}

git clone --quiet --bare --filter=blob:none "$upstream" "$work/artex"
artex() { git -C "$work/artex" "$@"; }
skills() { artex ls-tree -d --name-only "$1" skills/ | sed 's|^skills/||' | grep -E '^[A-Za-z0-9._-]+$' | sort; }

mapfile -t releases < <(artex tag | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V)
((${#releases[@]} > 1)) || { echo "Not enough releases found at $upstream" >&2; exit 1; }

# Continue after the last release reviewed. The first run covers only the latest.
reviewed=$(sed -nE 's/^Review ARTEX (v[0-9]+\.[0-9]+\.[0-9]+) for defensive work$/\1/p' "$work/titles" | sort -V | tail -n 1)
first=$((${#releases[@]} - 1))
if [[ -n $reviewed ]]; then
  first=${#releases[@]}
  for i in "${!releases[@]}"; do
    if [[ $(printf '%s\n' "$reviewed" "${releases[i]}" | sort -V | tail -n 1) != "$reviewed" ]]; then
      first=$i
      break
    fi
  done
fi
if ((first == ${#releases[@]})); then
  echo "The backlog already covers ARTEX $reviewed, the latest release."
  exit 0
fi

for ((i = first; i < ${#releases[@]}; i++)); do
  old=${releases[i - 1]} new=${releases[i]}
  skills "$old" >"$work/old"
  skills "$new" >"$work/new"
  artex diff --name-only --no-renames "$old" "$new" -- skills | cut -d / -f 2 | sort -u >"$work/changed"

  while read -r skill; do
    {
      echo "ARTEX $new added the skill [\`$skill\`]($upstream/tree/$new/skills/$skill). ARTEX describes it as:"
      printf '\n~~~text\n'
      artex show "$new:skills/$skill/SKILL.md" 2>/dev/null | sed -n '/^description:/{s/^description: *//p;q;}' | plain 600
      printf '~~~\n'
      cat <<'T'

If it only works offline and never touches a target, close this as not planned.

- [ ] Name the MITRE ATT&CK techniques it uses
- [ ] Run it against a lab system you own
- [ ] Record the result: blocked, detected, logged only or missed
- [ ] Build or improve the detection
- [ ] Rerun it, and check that normal traffic does not set off the detection
T
    } >"$work/body.md"
    create "Defend against ARTEX skill: $skill" "$work/body.md"
  done < <(comm -13 "$work/old" "$work/new")

  # Created last, because it marks the release as done.
  {
    echo "[ARTEX $new]($upstream/compare/$old...$new) is out. Tick off anything that needs no defensive work. For anything that does, turn the line into an issue with the \`$label\` label."
    comm -12 "$work/changed" "$work/old" | comm -12 - "$work/new" | as_tasks | section "Skills that changed"
    # Some releases use Windows line endings.
    artex show "$new:CHANGELOG.md" | tr -d '\r' |
      awk -v heading="## [${new#v}]" 'index($0, "## [") == 1 { on = index($0, heading) == 1 } on && /^### / { added = $0 == "### Added" } on && added' |
      sed -nE 's/^- \*\*([^*]+)\*\*.*/\1/p' | plain 200 | as_tasks | section "New features, from ARTEX's changelog"
    if [[ -z $reviewed ]]; then
      comm -12 "$work/old" "$work/new" | comm -23 - "$work/changed" | as_tasks | section "Other skills ARTEX already had"
    fi
  } >"$work/body.md"
  create "Review ARTEX $new for defensive work" "$work/body.md"
  reviewed=$new
done
