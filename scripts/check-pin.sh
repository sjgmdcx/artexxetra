#!/usr/bin/env bash
# Checks that offensive/ is exactly the approved ARTEX release, and that the
# defensive code does not depend on ARTEX's Go packages.
set -euo pipefail
cd "$(dirname "$0")/.."

upstream=https://github.com/BaaRai/ARTEX
fork=https://github.com/sjgmdcx/artex
fail() { echo "FAILED: $*" >&2; exit 1; }

release=$(cat ARTEX_RELEASE)
[[ $release =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "ARTEX_RELEASE must hold a release such as v1.2.3"

[[ $(git config -f .gitmodules submodule.offensive.url) == "$fork" ]] || fail "offensive/ must come from $fork"

read -r mode pinned _ < <(git ls-files -s offensive)
[[ $mode == 160000 ]] || fail "offensive/ must be a submodule"

# An annotated tag has a second line, ending in ^{}, for the commit it points to.
tagged=$(git ls-remote "$upstream" "refs/tags/$release" "refs/tags/$release^{}" | tail -n 1 | cut -f 1)
[[ -n $tagged ]] || fail "$release was not found at $upstream"
[[ $tagged == "$pinned" ]] || fail "offensive/ is at $pinned, but upstream's $release is $tagged"

# -e lists imports that are not in go.mod too, instead of stopping at them.
packages=$(go -C defensive list -e -deps -test ./...)
if grep -Ei '^github\.com/[^/]+/(artex|norma)(/|$)' <<<"$packages"; then
  fail "defensive/ must reach ARTEX through its API, not import its packages"
fi

echo "offensive/ is ARTEX $release ($pinned)"
