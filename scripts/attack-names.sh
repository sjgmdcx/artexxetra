#!/usr/bin/env bash
# Refreshes the ATT&CK technique names from MITRE's current data. Pass the ids to
# add. Enterprise and mobile techniques are both read, as the ids can be either.
# Run it after an ATT&CK release, and commit what changes. Needs jq and curl.
set -euo pipefail
cd "$(dirname "$0")/.."

file=defensive/internal/attack/names.json
base=https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master
enterprise=$(mktemp)
mobile=$(mktemp)
data=$(mktemp)
trap 'rm -f "$enterprise" "$mobile" "$data"' EXIT
curl -sfL "$base/enterprise-attack/enterprise-attack.json" -o "$enterprise"
curl -sfL "$base/mobile-attack/mobile-attack.json" -o "$mobile"
jq -s '{objects: (.[0].objects + .[1].objects)}' "$enterprise" "$mobile" > "$data"

ids=$( { [ -f "$file" ] && jq -r '.techniques | keys[]' "$file"; printf '%s\n' "$@"; } | sort -u | jq -R . | jq -s 'map(select(. != ""))')

jq --argjson ids "$ids" '
  .objects as $all
  | ($all | map(select(.type == "attack-pattern" and (.revoked // false | not) and (.x_mitre_deprecated // false | not))
      | {key: (.external_references[] | select(.source_name == "mitre-attack") | .external_id), value: .name})
      | from_entries) as $names
  | ($ids - ($names | keys)) as $gone
  | if ($gone | length) > 0 then error("not in current ATT&CK, or withdrawn: \($gone | join(", "))") else . end
  | {version: (first($all[] | select(.type == "x-mitre-collection") | .x_mitre_version)),
     techniques: (reduce $ids[] as $id ({}; .[$id] = $names[$id]))}
' "$data" > "$file.new"
mv "$file.new" "$file"
echo "Wrote $file from ATT&CK $(jq -r .version "$file")"
