#!/usr/bin/env bash
# Read-only presence census for the known public GitHub npm package.
set -euo pipefail
umask 077
fail() { printf 'package version census failed: %s\n' "$1" >&2; exit 1; }
[[ $# == 1 ]] || fail "expected one stable package version"
candidate=$1
[[ "$candidate" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "invalid stable version"
endpoint=/orgs/GoCodeAlone/packages/npm/mission-control-provider-sdk
# Require a known published version so inaccessible/empty data cannot be
# mistaken for permission to publish. Retain the historical immutable npm pin.
known_version=0.1.1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
get() {
  # Bound the request duration and file size, and never print response bodies or
  # CLI diagnostics (which may contain service details).
  (ulimit -f 2048; timeout -k 2s 10s gh api --hostname github.com --method GET "$1" > "$2" 2>/dev/null) ||
    fail "GitHub API request unavailable or denied"
  # Each jq streaming scalar/empty-container event completes its own path;
  # each close event completes its parent path. Repeated non-root value paths
  # identify duplicate JSON members, including scalar/container aliases.
  jq -e --stream -s '
    all(.[]; (.[0] | type == "array") and (length == 1 or length == 2)) and
    (map(if length == 2 then .[0] else .[0][0:-1] end) |
      map(select(length > 0)) | length == (unique | length))' "$2" >/dev/null 2>&1 ||
    fail "malformed or duplicate JSON members"
}
get "$endpoint" "$work/package.json"
jq -e -s 'length == 1 and (.[0] |
  type == "object" and
  (.name == "mission-control-provider-sdk" or .name == "@gocodealone/mission-control-provider-sdk") and
  .package_type == "npm" and .visibility == "public" and
  .repository.full_name == "GoCodeAlone/mission-control-edge")' "$work/package.json" >/dev/null 2>&1 ||
  fail "unexpected package identity"
: > "$work/versions.jsonl"
complete=false
for page in $(seq 1 20); do
  get "$endpoint/versions?per_page=100&page=$page" "$work/page.json"
  jq -e -s 'length == 1 and (.[0] | type == "array" and length <= 100 and
    all(.[]; type == "object" and (.id | type == "number" and . > 0 and floor == .) and
      (.name | type == "string" and length > 0 and length <= 128)))' "$work/page.json" >/dev/null 2>&1 ||
    fail "invalid or oversized version page"
  jq -c '.[] | {id,name}' "$work/page.json" >> "$work/versions.jsonl"
  count=$(jq 'length' "$work/page.json")
  if [[ "$count" -lt 100 ]]; then complete=true; break; fi
done
[[ "$complete" == true ]] || fail "version census exceeded bounded pagination"
jq -e -s --arg known "$known_version" '
  (map(.id) | length == (unique | length)) and
  (map(.name) | length == (unique | length)) and
  ([.[] | select(.name == $known)] | length == 1)' "$work/versions.jsonl" >/dev/null 2>&1 ||
  fail "ambiguous versions or known published version missing"
presence=$(jq -er -s --arg candidate "$candidate" 'if any(.[]; .name == $candidate) then "present" else "absent" end' "$work/versions.jsonl") ||
  fail "could not classify exact candidate version"
[[ "$presence" == present || "$presence" == absent ]] || fail "invalid classification"
printf '%s\n' "$presence"
