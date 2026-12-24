#!/usr/bin/env bash
# Opens a pull request when ARTEX has a newer release than the approved one.
# Runs in the "ARTEX release check" workflow. Set DRY_RUN=1 to print the pull
# request without creating anything.
set -euo pipefail
cd "$(dirname "$0")/.."

upstream=https://github.com/BaaRai/ARTEX
fork=https://github.com/sjgmdcx/artex
current=$(cat ARTEX_RELEASE)
old=$(git rev-parse HEAD:offensive)

latest=$(git ls-remote --refs --tags "$upstream" | sed 's|.*refs/tags/||' |
  grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1)
[[ -n $latest ]] || { echo "No releases found at $upstream" >&2; exit 1; }
if [[ $(printf '%s\n' "$current" "$latest" | sort -V | tail -n 1) == "$current" ]]; then
  echo "ARTEX $current is the latest release."
  exit 0
fi

branch=artex/$latest
if [[ -n $(git ls-remote --heads origin "$branch") ]]; then
  echo "$latest has already been proposed on $branch."
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet --bare --filter=blob:none "$upstream" "$work/artex"
new=$(git -C "$work/artex" rev-parse "refs/tags/$latest^{commit}")

{
  echo "ARTEX $latest is out. The approved release is $current. Merging this pull request approves the upgrade."
  echo
  git -C "$work/artex" fetch --quiet "$fork" main:refs/fork/main
  if ! git -C "$work/artex" merge-base --is-ancestor "$new" refs/fork/main; then
    echo "**Before merging:** open $fork and choose **Sync fork**. Your copy does not have this release yet."
    echo
  fi
  if ! git -C "$work/artex" merge-base --is-ancestor "$old" "$new"; then
    echo "**Warning:** this release does not build on the approved one, so ARTEX's history has changed. Find out why before you merge."
    echo
  fi
  echo "[Full comparison]($upstream/compare/$old...$new)"
  echo
  scripts/report-artex.sh "$work/artex" "$old" "$new"
} >"$work/body.md"

title="Upgrade ARTEX from $current to $latest"
if [[ -n ${DRY_RUN:-} ]]; then
  echo "# $title ($new)"
  cat "$work/body.md"
  exit 0
fi

git switch --quiet -c "$branch"
echo "$latest" >ARTEX_RELEASE
git add ARTEX_RELEASE
git update-index --cacheinfo "160000,$new,offensive"
git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
  commit --quiet -m "$title"
scripts/check-pin.sh
git push --quiet origin "$branch"

# GitHub only lets workflows open pull requests if the repository allows it.
if ! gh pr create --base main --head "$branch" --title "$title" --body-file "$work/body.md"; then
  { echo "Open the pull request: https://github.com/$GITHUB_REPOSITORY/compare/main...$branch?expand=1"; echo; cat "$work/body.md"; } >"$work/issue.md"
  gh issue create --title "$title" --body-file "$work/issue.md"
fi
