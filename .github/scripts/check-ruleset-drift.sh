#!/usr/bin/env bash
# Compares the committed rulesets (.github/rulesets/*.json) with the live ones on GitHub.
# Read-only: it never changes a ruleset. Exits 1 on drift, so the maintainer re-imports.
#
# - Rule types, conditions, target and enforcement must match exactly.
# - Rule parameters in the file must match live; live may add parameters the file leaves
#   out (GitHub fills in defaults).
# - bypass_actors are not compared: the API returns them only to ruleset admins.
#
# Usage: GITHUB_REPOSITORY=owner/repo [GITHUB_TOKEN=...] check-ruleset-drift.sh [FILE...]
set -euo pipefail

repo="${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY=owner/repo}"
api="https://api.github.com/repos/${repo}/rulesets"

fetch() {
    local auth=()
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
    fi
    curl -fsS "${auth[@]}" -H "Accept: application/vnd.github+json" \
        -H "X-GitHub-Api-Version: 2022-11-28" "$1"
}

# Turns a ruleset into the fields we compare; rules become {type: parameters}.
normalize='{
    name, target, enforcement,
    conditions: (.conditions // {}),
    rules: ((.rules // []) | map({(.type): (.parameters // {})}) | add // {})
}'

# True when every value in the file ($f) is present and equal in live ($l).
# Arrays must have the same length and each file element must match a live element.
check='
def sub($b):
    if type == "object" then
        . as $a | ($b | type) == "object"
        and all(($a | keys_unsorted[]); . as $k | ($a[$k] | sub($b[$k])))
    elif type == "array" then
        . as $a | ($b | type) == "array" and length == ($b | length)
        and all($a[]; . as $x | any($b[]; . as $y | ($x | sub($y))))
    else . == $b end;
($f | del(.rules)) == ($l | del(.rules))
and ($f.rules | keys) == ($l.rules | keys)
and ($f.rules | sub($l.rules))
'

files=("$@")
if [ ${#files[@]} -eq 0 ]; then
    files=(.github/rulesets/*.json)
fi

live_list="$(fetch "$api")"
drift=0
for file in "${files[@]}"; do
    name="$(jq -r .name "$file")"
    id="$(jq -r --arg n "$name" '.[] | select(.name == $n) | .id' <<<"$live_list")"
    if [ -z "$id" ]; then
        echo "DRIFT ${file}: no live ruleset named '${name}' (never imported, renamed or deleted)"
        drift=1
        continue
    fi
    want="$(jq -S "$normalize" "$file")"
    have="$(fetch "${api}/${id}" | jq -S "$normalize")"
    if jq -e -n --argjson f "$want" --argjson l "$have" "$check" >/dev/null; then
        echo "ok    ${file}: matches live ruleset '${name}' (id ${id})"
    else
        echo "DRIFT ${file}: live ruleset '${name}' (id ${id}) differs:"
        tmp="$(mktemp -d "${TMPDIR:-/tmp}/ruleset-drift.XXXXXX")"
        echo "$want" >"$tmp/committed"
        echo "$have" >"$tmp/live"
        diff -u "$tmp/committed" "$tmp/live" || true
        rm -r "$tmp"
        drift=1
    fi
done

if [ "$drift" -ne 0 ]; then
    echo
    echo "Re-import the changed file (Settings → Rules → Rulesets, or"
    echo "gh api -X PUT repos/${repo}/rulesets/<id> --input <file>), or update the file."
fi
exit "$drift"
