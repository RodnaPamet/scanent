#!/usr/bin/env bash
# CI's real run of the launcher, against the image the job just built. Not
# shipped in the launcher zip (scripts/build-launcher-zip.js names its files).
#
#   deploy/launcher/ci-run.sh <docker|podman> <image ref> [sh|ps1]
#
# ps1 runs scanent.ps1 under pwsh, which on Linux takes the same paths.
#
# Every path is a host path under $RUNNER_TEMP (or a scratch folder), so what is
# under test is the launcher's same-path mounts: init writes the set-up, doctor
# and assess read the estate and write the results, verify reads the report,
# and a configuration naming a folder this computer lacks is refused.
set -euo pipefail

runtime="$1"
image="$2"
here="$(cd -P "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
flavour="${3:-sh}"

export SCANENT_LAUNCHER_TEST=1 SCANENT_IMAGE="$image"
w="$(mktemp -d "${RUNNER_TEMP:-/tmp}/scanent-launcher.XXXXXX")"
chmod 0700 "$w"

case "$flavour" in
    sh) run() { "$here/scanent.sh" --runtime "$runtime" "$@"; } ;;
    ps1) run() { pwsh -NoLogo -NoProfile -File "$here/scanent.ps1" --runtime "$runtime" "$@"; } ;;
    *) echo "unknown launcher: $flavour" >&2; exit 2 ;;
esac

echo "== init"
node "$repo/deploy/windows/ci-estate.js" estate "$w/estate"
printf '{"answers":"scanent-init-answers/1","estate":"ci-launcher","sources":[{"kind":"code","roots":[{"label":"agents","path":"%s"}]}]}\n' \
    "$w/estate" > "$w/answers.json"
run init --dir "$w/setup" --answers "$w/answers.json"
grep -q "\"dir\": \"$w/setup/out\"" "$w/setup/config.json"
test -f "$w/setup/scanent.env"

echo "== doctor"
code=0
run doctor --config "$w/setup/config.json" || code=$?
[ "$code" = 0 ] || [ "$code" = 3 ] || { echo "doctor exited $code" >&2; exit 1; }

echo "== assess"
run assess --config "$w/setup/config.json" --continue-on-warn
runs=("$w"/setup/out/runs/*/)
[ "${#runs[@]}" = 1 ] || { echo "expected one run, found ${#runs[@]}" >&2; exit 1; }
ls "$w"/setup/out/shares/*.zip > /dev/null
# The results were written by the invoking user, not by root or a mapped id.
owner="$(stat -c %u "${runs[0]}report.signed.json")"
[ "$owner" = "$(id -u)" ] || { echo "the report is owned by uid $owner, not $(id -u)" >&2; exit 1; }

echo "== verify"
run verify "${runs[0]}report.signed.json"

echo "== the scan read the estate through the mount"
node "$repo/deploy/windows/ci-estate.js" digest "${runs[0]}results.json" > "$w/digest.json"
node -e '
const d = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
const agents = d.agents.length, rules = d.agentRules ? d.agentRules.findings.length : 0;
if (agents !== 2 || rules !== 1) { console.error(`expected 2 agents and 1 rule finding, got ${agents} and ${rules}`); process.exit(1); }
' "$w/digest.json"

echo "== a configuration naming a folder this computer lacks is refused"
sed "s#\"$w/estate\"#\"/estate\"#" "$w/setup/config.json" > "$w/setup/elsewhere.json"
code=0
out="$(run scan --config "$w/setup/elsewhere.json" 2>&1)" || code=$?
echo "$out"
[ "$code" = 4 ] || { echo "expected exit 4, got $code" >&2; exit 1; }
echo "$out" | grep -q 'names /estate, which does not exist on this computer'

echo "scanent.$flavour ran under $runtime"
