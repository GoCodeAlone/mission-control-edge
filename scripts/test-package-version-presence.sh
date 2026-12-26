#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/release/sdk/typescript" "$tmp/release/scripts"
cp "$root/scripts/package-version-presence.sh" "$tmp/release/scripts/"
cat > "$tmp/bin/timeout" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == -k && "$2" == 2s && "$3" == 10s && "$4" == gh ]] || exit 9
shift 3
exec "$@"
MOCK
cat > "$tmp/bin/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == attestation && "$2" == verify ]]; then
  [[ -n "${MOCK_DIGEST:-}" && -f "$3" ]] || exit 9
  jq -nc --arg digest "$MOCK_DIGEST" '[{verificationResult:{statement:{subject:[{digest:{sha256:$digest}}],predicate:{spdxVersion:"SPDX-2.3"}}}}]'
  exit 0
fi
if [[ "$1" == api && "$2" == repos/GoCodeAlone/mission-control-edge/commits/main ]]; then
  [[ "$#" == 4 && "$3" == --jq && "$4" == 'select(.commit.verification.verified == true) | .sha' ]] || exit 9
  printf 'main\n' >> "$MAIN_CALLS"
  phase=pre
  [[ "$(wc -l < "$MAIN_CALLS" | tr -d ' ')" == 1 ]] || phase=post
  case "${MAIN_MODE:-ok}" in
    "$phase"-mismatch) printf '%s\n' ffffffffffffffffffffffffffffffffffffffff; exit 0;;
    "$phase"-fail) printf '%s\n' "$GITHUB_SHA"; exit 1;;
    "$phase"-timeout) printf '%s\n' "$GITHUB_SHA"; exit 124;;
  esac
  printf '%s\n' "$GITHUB_SHA"
  exit 0
fi
[[ "$#" == 6 && "$1" == api && "$2" == --hostname && "$3" == github.com && "$4" == --method && "$5" == GET ]] || exit 9
endpoint=/orgs/GoCodeAlone/packages/npm/mission-control-provider-sdk
if [[ "$6" == "$endpoint" && -n "${CENSUS_COUNT:-}" ]]; then
  printf 'census\n' >> "$CENSUS_COUNT"
fi
case "$MODE" in deny401|deny403|deny404|network) printf '%s dummy-secret\n' "$MODE" >&2; exit 1;; esac
if [[ "$6" == "$endpoint" ]]; then
  case "$MODE" in
    wrong-package) printf '{"name":"other","package_type":"npm","visibility":"public","repository":{"full_name":"GoCodeAlone/mission-control-edge"}}\n';;
    private) printf '{"name":"mission-control-provider-sdk","package_type":"npm","visibility":"private","repository":{"full_name":"GoCodeAlone/mission-control-edge"}}\n';;
    wrong-repo) printf '{"name":"mission-control-provider-sdk","package_type":"npm","visibility":"public","repository":{"full_name":"GoCodeAlone/other"}}\n';;
    duplicate-metadata) printf '{"name":"other","name":"mission-control-provider-sdk","package_type":"npm","visibility":"public","repository":{"full_name":"GoCodeAlone/mission-control-edge"}}\n';;
    duplicate-repo) printf '{"name":"mission-control-provider-sdk","package_type":"npm","visibility":"public","repository":{"x":"wrong"},"repository":{"full_name":"GoCodeAlone/mission-control-edge"}}\n';;
    malformed-metadata) printf '{"name":';;
    *) printf '{"name":"mission-control-provider-sdk","package_type":"npm","visibility":"public","repository":{"full_name":"GoCodeAlone/mission-control-edge"}}\n';;
  esac
  exit 0
fi
[[ "$6" == "$endpoint/versions?per_page=100&page="* ]] || exit 9
page=${6##*=}
case "$MODE" in
  malformed-page) printf '[{"id":1,';;
  trailing-page) printf '[{"id":1,"name":"0.1.1"}] []\n';;
  wrong-type) printf '{"id":1,"name":"0.1.1"}\n';;
  duplicate-member) printf '[{"id":1,"name":"wrong","name":"0.1.1"}]\n';;
  duplicate-alias) printf '[{"id":1,"name":{"x":"wrong"},"name":"0.1.1"}]\n';;
  wrong-id) printf '[{"id":"1","name":"0.1.1"}]\n';;
  duplicate-name) printf '[{"id":1,"name":"0.1.1"},{"id":2,"name":"0.1.1"}]\n';;
  duplicate-id) printf '[{"id":1,"name":"0.1.1"},{"id":1,"name":"0.1.2"}]\n';;
  missing-known) printf '[{"id":2,"name":"0.1.2"}]\n';;
  empty) printf '[]\n';;
  oversized) jq -nc '[range(101)|{id:(.+1),name:("1.0."+tostring)}]';;
  eventual)
    if [[ "$(wc -l < "$CENSUS_COUNT" | tr -d ' ')" == 1 ]]; then printf '[{"id":1,"name":"0.1.1"}]\n'
    else printf '[{"id":1,"name":"0.1.1"},{"id":2,"name":"0.1.2"}]\n'; fi;;
  absent) printf '[{"id":1,"name":"0.1.1"}]\n';;
  present) printf '[{"id":1,"name":"0.1.1"},{"id":2,"name":"0.1.2"}]\n';;
  paginated|later-denied|bounded)
    if [[ "$MODE" == bounded || "$page" == 1 ]]; then
      jq -nc --argjson page "$page" '[range(100)|{id:(.+100*$page),name:("2."+($page|tostring)+"."+tostring)}]'
    elif [[ "$MODE" == later-denied ]]; then exit 1
    else printf '[{"id":1,"name":"0.1.1"},{"id":2,"name":"0.1.2"}]\n'; fi;;
  *) exit 9;;
esac
MOCK
cat > "$tmp/bin/npm" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  pack)
    dest=
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == --pack-destination ]]; then shift; dest=$1; fi
      shift
    done
    [[ "$dest" == "$RUNNER_TEMP/existing-package" || "$dest" == "$RUNNER_TEMP/published-package" ]] || exit 9
    cp "$MOCK_EXISTING" "$dest/existing.tgz"; printf 'existing.tgz\n';;
  publish) printf 'publish\n' >> "$MARKER";;
  *) exit 9;;
esac
MOCK
# GNU sha256sum is native to the Ubuntu release runner. On macOS use the
# equivalent real local SHA-256 computation, never a mocked digest.
if ! command -v sha256sum >/dev/null 2>&1; then
  cat > "$tmp/bin/sha256sum" <<'MOCK'
#!/usr/bin/env bash
exec shasum -a 256 "$@"
MOCK
fi
cat > "$tmp/bin/sleep" <<'MOCK'
#!/usr/bin/env bash
[[ "$#" == 1 && "$1" == 5 ]] || exit 9
MOCK
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" GH_TOKEN=dummy-secret
count=0
for mode in absent present paginated; do
  expected=present; [[ "$mode" != absent ]] || expected=absent
  [[ "$(MODE="$mode" bash "$root/scripts/package-version-presence.sh" 0.1.2)" == "$expected" ]]
  count=$((count+1))
done
for mode in deny401 deny403 deny404 network wrong-package private wrong-repo duplicate-metadata duplicate-repo malformed-metadata malformed-page trailing-page wrong-type duplicate-member duplicate-alias wrong-id duplicate-name duplicate-id missing-known empty oversized later-denied bounded; do
  if MODE="$mode" bash "$root/scripts/package-version-presence.sh" 0.1.2 >"$tmp/out" 2>"$tmp/err"; then
    printf 'unexpected acceptance: %s\n' "$mode" >&2; exit 1
  fi
  [[ ! -s "$tmp/out" ]]
  if grep -q dummy-secret "$tmp/err"; then
    printf 'unexpected secret output: %s\n' "$mode" >&2; exit 1
  fi
  count=$((count+1))
done
if MODE=absent bash "$root/scripts/package-version-presence.sh" '../bad' >"$tmp/out" 2>"$tmp/err"; then exit 1; fi
[[ ! -s "$tmp/out" ]]; count=$((count+1))
# Exercise the actual tag workflow's compare-or-publish run body with inert npm
# and API stubs; a denial or conflicting existing byte stream cannot publish.
awk '/^      - name: Publish immutable package version$/ {step=1; next} step && /^        run: \|/ {body=1; next} body && /^      - name:/ {exit} body {sub(/^          /,""); print}' "$root/.github/workflows/release.yml" > "$tmp/release-step.sh"
[[ -s "$tmp/release-step.sh" ]]
cd "$tmp/release"
export VERSION=0.1.2 TARBALL=candidate.tgz RUNNER_TEMP="$tmp" MARKER="$tmp/publish-marker" MOCK_EXISTING="$tmp/existing.tgz"
printf 'exact bytes\n' > sdk/typescript/candidate.tgz
cp sdk/typescript/candidate.tgz "$MOCK_EXISTING"
MODE=present bash -e "$tmp/release-step.sh"
[[ ! -e "$MARKER" ]]; count=$((count+1))
printf 'different bytes\n' > "$MOCK_EXISTING"
if MODE=present bash -e "$tmp/release-step.sh"; then exit 1; fi
[[ ! -e "$MARKER" ]]; count=$((count+1))
if MODE=deny403 bash -e "$tmp/release-step.sh"; then exit 1; fi
[[ ! -e "$MARKER" ]]; count=$((count+1))
MODE=absent bash -e "$tmp/release-step.sh"
[[ "$(cat "$MARKER")" == publish ]]; count=$((count+1))
# Run the actual final verification body with synthetic API, npm, and
# attestation receipts. No verification condition may reach a publish action.
awk '/^      - name: Verify published package identity and attestations$/ {step=1; next} step && /^        run: \|/ {body=1; next} body && /^      - name:/ {exit} body && /^  clean-consumer:/ {exit} body {sub(/^          /,""); print}' "$root/.github/workflows/release.yml" > "$tmp/verify-step.sh"
[[ -s "$tmp/verify-step.sh" ]]
rm -f "$MARKER"
cp sdk/typescript/candidate.tgz "$MOCK_EXISTING"
export MOCK_DIGEST="$(sha256sum sdk/typescript/candidate.tgz | cut -d' ' -f1)" CENSUS_COUNT="$tmp/census-count"
export GITHUB_REF_NAME=v0.1.2
for mode in present eventual paginated; do
  : > "$CENSUS_COUNT"
  MODE="$mode" bash -e "$tmp/verify-step.sh"
  expected=1; [[ "$mode" != eventual ]] || expected=2
  [[ "$(wc -l < "$CENSUS_COUNT" | tr -d ' ')" == "$expected" && ! -e "$MARKER" ]]
  count=$((count+1))
done
for mode in deny403 malformed-page later-denied absent; do
  : > "$CENSUS_COUNT"
  if MODE="$mode" bash -e "$tmp/verify-step.sh"; then exit 1; fi
  expected=1; [[ "$mode" != absent ]] || expected=3
  [[ "$(wc -l < "$CENSUS_COUNT" | tr -d ' ')" == "$expected" && ! -e "$MARKER" ]]
  count=$((count+1))
done
# Exercise the actual source-authority step. Matching stdout from a failed
# git or gh command (including timeout after output) never proves the SHA.
cat > "$tmp/bin/git" <<'MOCK'
#!/usr/bin/env bash
[[ "$#" == 2 && "$1" == rev-parse && "$2" == HEAD ]] || exit 9
case "${GIT_MODE:-ok}" in
  mismatch) printf '%s\n' ffffffffffffffffffffffffffffffffffffffff; exit 0;;
  fail) printf '%s\n' "$GITHUB_SHA"; exit 1;;
esac
printf '%s\n' "$GITHUB_SHA"
MOCK
chmod +x "$tmp/bin/git"
awk '/^      - name: Verify exact current source and package presence$/ {step=1; next} step && /^        run: \|/ {body=1; next} body && /^  clean-consumer:/ {exit} body {sub(/^          /,""); print}' "$root/.github/workflows/ci.yml" > "$tmp/main-step.sh"
[[ -s "$tmp/main-step.sh" ]]
printf '{"version":"0.1.2"}\n' > sdk/typescript/package.json
printf '{"version":"0.1.2","packages":{"":{"version":"0.1.2"}}}\n' > sdk/typescript/package-lock.json
export GITHUB_SHA=1111111111111111111111111111111111111111 MAIN_CALLS="$tmp/main-calls"
for mode in absent present; do
  : > "$MAIN_CALLS"; : > "$CENSUS_COUNT"
  MODE="$mode" bash -e "$tmp/main-step.sh" > "$tmp/out"
  [[ "$(cat "$tmp/out")" == "release_package_presence source=$GITHUB_SHA version=0.1.2 presence=$mode" ]]
  [[ "$(wc -l < "$MAIN_CALLS" | tr -d ' ')" == 2 && "$(wc -l < "$CENSUS_COUNT" | tr -d ' ')" == 1 ]]
  count=$((count+1))
done
for mode in fail mismatch; do
  : > "$MAIN_CALLS"; : > "$CENSUS_COUNT"
  if MODE=absent GIT_MODE="$mode" bash -e "$tmp/main-step.sh" > "$tmp/out"; then exit 1; fi
  [[ ! -s "$tmp/out" && ! -s "$MAIN_CALLS" && ! -s "$CENSUS_COUNT" ]]
  count=$((count+1))
done
for mode in pre-fail pre-timeout pre-mismatch post-fail post-timeout post-mismatch; do
  : > "$MAIN_CALLS"; : > "$CENSUS_COUNT"
  if MODE=absent MAIN_MODE="$mode" bash -e "$tmp/main-step.sh" > "$tmp/out"; then exit 1; fi
  [[ ! -s "$tmp/out" ]]
  expected=1; expected_census=0
  if [[ "$mode" == post-* ]]; then expected=2; expected_census=1; fi
  [[ "$(wc -l < "$MAIN_CALLS" | tr -d ' ')" == "$expected" && "$(wc -l < "$CENSUS_COUNT" | tr -d ' ')" == "$expected_census" ]]
  count=$((count+1))
done
printf 'package_presence_mock_cases_passed=%s\n' "$count"
