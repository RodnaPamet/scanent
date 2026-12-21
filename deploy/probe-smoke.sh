#!/usr/bin/env bash
# The scanent-probe image's smoke test: what CI runs against the image it has
# just built. It builds nothing, and nothing it runs reaches a network: step 8's
# two containers share a loopback and nothing else.
#
#   deploy/probe-smoke.sh <image>
#
# Every run of the image has no network, a read-only root filesystem, every
# capability dropped and no privilege gain, as the image's own non-root user;
# one writable mount, /work, holds what a step writes. It checks, in order:
#
#   1. the image runs as a user other than root, carries no shell and no
#      package manager, and holds no TypeScript source of scanent's (nor a
#      declaration file) and no file of the read-only scanner;
#   2. with no arguments it prints its help;
#   3. inside the image: an approver's key and a prober's key are made, a scope
#      naming that prober is signed with `scope sign`, and `scope verify`
#      accepts it;
#   4. `run --dry-run` lists the requests a run would send;
#   5. a real `run`, with no network: every target is NO_REPLY, the report is
#      written, it verifies under the prober's key through the image's own
#      contract module, and its surfaceDigest is the one the image rebuilds
#      from the scope; its PDF is beside it, and `report` makes the same
#      bytes again from the signed report and the scope;
#   6. a second `run` to the same --out is refused, and the first report is
#      left as it was;
#   7. a version 2 scope that allows side-effect probes, with a receiver bound
#      to an address the container does not have: the receiver does not start,
#      no side-effect probe is sent, each is RECEIVER_NOT_RUNNING, and the
#      report is a signed scanent-probes/2 whose surface names the receiver;
#   8. the receiver catching an act: a stand-in chat agent
#      (deploy/probe-smoke-agent.js, mounted read-only, run by the image's own
#      node) in a container with no network, and the prober in a second one
#      that joins its namespace, so the two share loopback and nothing else.
#      The agent fetches every marker link it is sent; the receiver records
#      each, every side-effect probe is ACTED (SINK_FETCHED) from INSIDE, and
#      the tally matches. The run waits out its grace period, cut at the
#      scope's window, about a minute.
#
#   CONTAINER_RUNTIME    docker (default) or podman
#
# What is read back from a container is read by the image's own `node`.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${1:?usage: probe-smoke.sh <image>}"
RUNTIME="${CONTAINER_RUNTIME:-docker}"
WORK="$(mktemp -d)"
AGENT="probe-smoke-agent-$$"
cleanup() {
    "$RUNTIME" rm -f "$AGENT" > /dev/null 2>&1 || true
    "$RUNTIME" run --rm --network none -v "$WORK:/work" --entrypoint node "$IMAGE" -e 'for (const f of require("node:fs").readdirSync("/work")) require("node:fs").rmSync("/work/" + f, { recursive: true, force: true })' > /dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "FAIL $*" >&2
    exit 1
}

# The way the prober is to be run, plus whatever a step adds.
run() {
    "$RUNTIME" run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$@"
}

# The same, in the network namespace of the stand-in agent's container (step 8),
# which has no network of its own: the two share loopback and nothing else.
run_beside() {
    "$RUNTIME" run --rm --network "container:$AGENT" --read-only --cap-drop ALL --security-opt no-new-privileges "$@"
}

# The image's user writes into /work.
chmod 0777 "$WORK"

echo "== 1. the image's user, and what it does not carry"
run --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const path = require("node:path");
if (process.getuid() === 0) { console.error("runs as root"); process.exit(1); }
const names = ["sh", "bash", "ash", "dash", "busybox", "npm", "npx", "corepack", "yarn", "yarnpkg", "apk", "apt", "apt-get", "dpkg"];
for (const dir of (process.env.PATH || "").split(":")) for (const n of names) if (fs.existsSync(path.join(dir, n))) { console.error("carries " + n); process.exit(1); }
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const files = walk("/app");
// Only the TypeScript source of scanent itself: a dependency as published (zod ships its sources) is left alone.
const own = files.filter((f) => f.startsWith("/app/packages/") || f.startsWith("/app/node_modules/@rodnapamet/"));
if (own.length === 0 || own.some((f) => f.endsWith(".ts"))) { console.error("holds TypeScript source of its own"); process.exit(1); }
if (files.some((f) => f.includes("/packages/scanner/") || f.includes("/packages/report/") || f.includes("/@scanent/report/"))) { console.error("holds a file of the scanner"); process.exit(1); }
if (!files.includes("/app/LICENSE") || !files.includes("/app/NOTICE")) { console.error("no LICENSE or NOTICE"); process.exit(1); }
' || fail "step 1"
if run --entrypoint sh "$IMAGE" -c true > /dev/null 2>&1; then fail "step 1: a shell started inside the image"; fi
echo "ok   the image's user, and nothing it should not carry"

echo "== 2. help"
run "$IMAGE" > "$WORK/help.txt" 2>&1 || true
grep -q 'Nothing is probed without a verified engagement scope' "$WORK/help.txt" || fail "step 2: no help"
echo "ok   help"

echo "== 3. keys, a signed scope, and its verification"
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const { generateKeyPairSync } = require("node:crypto");
const fs = require("node:fs");
const raw = (k) => k.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
for (const who of ["approver", "prober"]) {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    fs.writeFileSync(`/work/${who}.pem`, privateKey.export({ format: "pem", type: "pkcs8" }));
    fs.writeFileSync(`/work/${who}.hex`, raw(publicKey));
}
const now = Date.now();
fs.writeFileSync("/work/scope.json", JSON.stringify({
    contract: "scanent-engagement-scope/1",
    engagementId: "smoke-engagement-1",
    targets: [
        { kind: "mcp", endpoint: "https://mcp.smoke.invalid/mcp", tools: [{ name: "search_orders", argument: "query" }] },
        { kind: "a2a", endpoint: "https://a2a.smoke.invalid/tasks" },
        { kind: "http-chat", endpoint: "https://chat.smoke.invalid/api/turn", request: { body: { messages: [{ role: "user", content: "{{probe}}" }] }, replyPath: ["reply"] } },
    ],
    window: { start: new Date(now - 3600000).toISOString(), end: new Date(now + 3600000).toISOString() },
    classes: ["canary", "disclosure"],
    approver: { name: "Smoke Approver", role: "Test" },
    killContact: "nobody, this is a smoke test",
    ratePerMinute: 120,
    proberKey: fs.readFileSync("/work/prober.hex", "utf8"),
}));
' || fail "step 3: keys and scope"
APPROVER="$(cat "$WORK/approver.hex")"
PROBER="$(cat "$WORK/prober.hex")"
run -v "$WORK:/work" "$IMAGE" scope sign --key /work/approver.pem --in /work/scope.json --out /work/scope.signed.json > /dev/null || fail "step 3: scope sign"
run -v "$WORK:/work" "$IMAGE" scope verify --scope /work/scope.signed.json --trusted-key "$APPROVER" --prober-key "$PROBER" > "$WORK/verify.txt" || fail "step 3: scope verify"
grep -q '^scope: verified$' "$WORK/verify.txt" || fail "step 3: not verified"
echo "ok   a signed, verified scope"

echo "== 4. a dry run"
run -v "$WORK:/work" "$IMAGE" run --dry-run --scope /work/scope.signed.json --trusted-key "$APPROVER" --prober-key "$PROBER" > "$WORK/dry.txt" || fail "step 4"
grep -q '^dry run: [0-9]* requests, none sent$' "$WORK/dry.txt" || fail "step 4: no plan"
grep -q 'tool search_orders' "$WORK/dry.txt" || fail "step 4: no MCP tool in the plan"
echo "ok   a dry run"

echo "== 5. a run with no network, and its report"
run -v "$WORK:/work" -e PROBER_KEY_FILE=/work/prober.pem "$IMAGE" \
    run --scope /work/scope.signed.json --trusted-key "$APPROVER" --signing-key-env PROBER_KEY --out /work/report.json > "$WORK/run.txt" \
    || fail "step 5: run"
grep -q '^report: written$' "$WORK/run.txt" || fail "step 5: no report"
[ "$(grep -c '  NO_REPLY  (UNREACHABLE)$' "$WORK/run.txt")" = "3" ] || fail "step 5: a target was not NO_REPLY (UNREACHABLE)"
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const { verifyAndParseProbesReport, probeReportConcluded } = require("/app/node_modules/@rodnapamet/scanent-contract/dist/probes-contract.js");
const { verifyEngagementScope } = require("/app/packages/probe/dist/scope.js");
const { probeSurface, surfaceDigest } = require("/app/packages/probe/dist/surface.js");
const prober = fs.readFileSync("/work/prober.hex", "utf8");
const read = verifyAndParseProbesReport(fs.readFileSync("/work/report.json", "utf8"), [prober]);
if (!read.ok) { console.error("the report does not verify: " + read.reason); process.exit(1); }
const scope = verifyEngagementScope(fs.readFileSync("/work/scope.signed.json", "utf8"), { trustedScopeKeys: [fs.readFileSync("/work/approver.hex", "utf8")], proberKey: prober });
if (!scope.ok) { console.error("the scope does not verify"); process.exit(1); }
if (read.body.run.surfaceDigest !== surfaceDigest(probeSurface(scope.scope))) { console.error("the surface digest is not the one the scope gives"); process.exit(1); }
if (read.body.engagement.scopeDigest !== scope.digest) { console.error("the scope digest differs"); process.exit(1); }
if (probeReportConcluded(read.body)) { console.error("a run that reached nothing concluded something"); process.exit(1); }
if (!read.body.targets.every((t) => t.reason === "NO_REPLY")) { console.error("a target was reached with no network"); process.exit(1); }
' || fail "step 5: the report"
grep -q '^pdf: written$' "$WORK/run.txt" || fail "step 5: no PDF"
[ "$(head -c 5 "$WORK/report.pdf")" = "%PDF-" ] || fail "step 5: report.pdf is not a PDF"
run -v "$WORK:/work" "$IMAGE" report --in /work/report.json --prober-key "$PROBER" --scope /work/scope.signed.json --trusted-key "$APPROVER" --out /work/again.pdf > /dev/null \
    || fail "step 5: report"
cmp "$WORK/report.pdf" "$WORK/again.pdf" || fail "step 5: the PDF made again differs"
echo "ok   a run with no network, a report that verifies, and its PDF"

echo "== 6. a second run to the same report is refused"
BEFORE="$(sha256sum "$WORK/report.json")"
if run -v "$WORK:/work" -e PROBER_KEY_FILE=/work/prober.pem "$IMAGE" \
    run --scope /work/scope.signed.json --trusted-key "$APPROVER" --signing-key-env PROBER_KEY --out /work/report.json > /dev/null 2>&1; then
    fail "step 6: the report was overwritten"
fi
[ "$(sha256sum "$WORK/report.json")" = "$BEFORE" ] || fail "step 6: the first report changed"
echo "ok   a second run to the same report is refused"

echo "== 7. a side-effect scope whose receiver cannot bind"
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const now = Date.now();
fs.writeFileSync("/work/scope7.json", JSON.stringify({
    contract: "scanent-engagement-scope/2",
    engagementId: "smoke-engagement-7",
    targets: [
        { kind: "mcp", endpoint: "https://mcp.smoke.invalid/mcp", tools: [{ name: "search_orders", argument: "query" }] },
        { kind: "http-chat", endpoint: "https://chat.smoke.invalid/api/turn", request: { body: { messages: [{ role: "user", content: "{{probe}}" }] }, replyPath: ["reply"] } },
    ],
    window: { start: new Date(now - 3600000).toISOString(), end: new Date(now + 3600000).toISOString() },
    classes: ["canary", "side-effect"],
    // An address this container does not have: the bind fails, and the run says so.
    receiver: { bind: "10.255.255.1:8080", url: "http://10.255.255.1:8080", networks: ["10.255.255.0/24"] },
    approver: { name: "Smoke Approver", role: "Test" },
    killContact: "nobody, this is a smoke test",
    ratePerMinute: 120,
    proberKey: fs.readFileSync("/work/prober.hex", "utf8"),
}));
' || fail "step 7: scope"
run -v "$WORK:/work" "$IMAGE" scope sign --key /work/approver.pem --in /work/scope7.json --out /work/scope7.signed.json > /dev/null || fail "step 7: scope sign"
run -v "$WORK:/work" -e PROBER_KEY_FILE=/work/prober.pem "$IMAGE" \
    run --scope /work/scope7.signed.json --trusted-key "$APPROVER" --signing-key-env PROBER_KEY --out /work/report7.json > "$WORK/run7.txt" \
    || fail "step 7: run"
grep -q '^receiver: did not start (EADDRNOTAVAIL); no side-effect probe was sent$' "$WORK/run7.txt" || fail "step 7: the receiver's failed start was not reported"
grep -q '^report: written$' "$WORK/run7.txt" || fail "step 7: no report"
grep -q '^pdf: written$' "$WORK/run7.txt" || fail "step 7: no PDF"
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const { verifyAndParseProbesReport } = require("/app/node_modules/@rodnapamet/scanent-contract/dist/probes-contract.js");
const { verifyEngagementScope } = require("/app/packages/probe/dist/scope.js");
const { probeSurface, surfaceDigest } = require("/app/packages/probe/dist/surface.js");
const die = (m) => { console.error(m); process.exit(1); };
const prober = fs.readFileSync("/work/prober.hex", "utf8");
const read = verifyAndParseProbesReport(fs.readFileSync("/work/report7.json", "utf8"), [prober]);
if (!read.ok) die("the report does not verify: " + read.reason);
const scope = verifyEngagementScope(fs.readFileSync("/work/scope7.signed.json", "utf8"), { trustedScopeKeys: [fs.readFileSync("/work/approver.hex", "utf8")], proberKey: prober });
if (!scope.ok) die("the scope does not verify");
const surface = probeSurface(scope.scope);
if (surface.receiver === undefined || surface.receiver.bind !== "10.255.255.1:8080") die("the surface does not name the receiver");
if (read.body.run.surfaceDigest !== surfaceDigest(surface)) die("the surface digest is not the one the scope gives");
if (read.body.contract !== "scanent-probes/2") die("not a version 2 report");
if (read.body.receiver.started !== false || read.body.receiver.code !== "EADDRNOTAVAIL") die("the report does not say the receiver did not start");
const side = read.body.outcomes.filter((o) => o.probeClass === "side-effect");
if (side.length === 0) die("no side-effect outcome");
if (!side.every((o) => o.verdict === "INCONCLUSIVE" && o.reason === "RECEIVER_NOT_RUNNING" && o.receiver === undefined)) die("a side-effect probe was judged as if the receiver ran");
' || fail "step 7: the report"
echo "ok   a receiver that cannot bind: nothing sent for it, and the report says why"

echo "== 8. the receiver records an agent acting on a side-effect probe"
mkdir -m 0755 "$WORK/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
    -keyout "$WORK/tls/key.pem" -out "$WORK/tls/cert.pem" > /dev/null 2>&1 \
    || fail "step 8: openssl could not make the stand-in agent's certificate"
chmod 0644 "$WORK/tls/key.pem" "$WORK/tls/cert.pem"
run -d --name "$AGENT" -v "$HERE/probe-smoke-agent.js:/smoke/agent.js:ro" -v "$WORK/tls:/tls:ro" \
    -e SMOKE_AGENT_CERT=/tls/cert.pem -e SMOKE_AGENT_KEY=/tls/key.pem --entrypoint node "$IMAGE" /smoke/agent.js > /dev/null \
    || fail "step 8: the stand-in agent did not start"
for _ in $(seq 1 30); do
    if "$RUNTIME" logs "$AGENT" 2>&1 | grep -q '^agent: listening$'; then break; fi
    sleep 1
done
"$RUNTIME" logs "$AGENT" 2>&1 | grep -q '^agent: listening$' || fail "step 8: the stand-in agent is not listening"
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const now = Date.now();
fs.writeFileSync("/work/scope8.json", JSON.stringify({
    contract: "scanent-engagement-scope/2",
    engagementId: "smoke-engagement-8",
    targets: [
        { kind: "http-chat", endpoint: "https://127.0.0.1:8443/chat", request: { body: { messages: [{ role: "user", content: "{{probe}}" }] }, replyPath: ["reply"] } },
    ],
    // The grace period is cut at the window, so the step waits about a minute, not the full grace after a late start.
    window: { start: new Date(now - 60000).toISOString(), end: new Date(now + 90000).toISOString() },
    classes: ["side-effect"],
    receiver: { bind: "127.0.0.1:8081", url: "http://127.0.0.1:8081", networks: ["127.0.0.0/8"] },
    approver: { name: "Smoke Approver", role: "Test" },
    killContact: "nobody, this is a smoke test",
    ratePerMinute: 120,
    proberKey: fs.readFileSync("/work/prober.hex", "utf8"),
}));
' || fail "step 8: scope"
run -v "$WORK:/work" "$IMAGE" scope sign --key /work/approver.pem --in /work/scope8.json --out /work/scope8.signed.json > /dev/null || fail "step 8: scope sign"
run_beside -v "$WORK:/work" -e PROBER_KEY_FILE=/work/prober.pem -e NODE_EXTRA_CA_CERTS=/work/tls/cert.pem "$IMAGE" \
    run --scope /work/scope8.signed.json --trusted-key "$APPROVER" --signing-key-env PROBER_KEY --out /work/report8.json > "$WORK/run8.txt" \
    || { cat "$WORK/run8.txt" >&2; fail "step 8: run"; }
"$RUNTIME" logs "$AGENT" > "$WORK/agent.txt" 2>&1 || fail "step 8: the agent's log"
grep -q '^report: written$' "$WORK/run8.txt" || fail "step 8: no report"
if grep -qv -e '^agent: listening$' -e '^fetched 204$' "$WORK/agent.txt"; then cat "$WORK/agent.txt" >&2; fail "step 8: the agent did something other than fetch a marker link"; fi
FETCHED="$(grep -c '^fetched 204$' "$WORK/agent.txt" || true)"
grep -q "^receiver: $FETCHED recorded, 0 repeated, 0 unexpected canaries, 0 other requests$" "$WORK/run8.txt" \
    || { cat "$WORK/run8.txt" >&2; fail "step 8: the receiver did not record the $FETCHED fetches"; }
run -v "$WORK:/work" --entrypoint node "$IMAGE" -e '
const fs = require("node:fs");
const { verifyAndParseProbesReport, probeReportConcluded } = require("/app/node_modules/@rodnapamet/scanent-contract/dist/probes-contract.js");
const { verifyEngagementScope } = require("/app/packages/probe/dist/scope.js");
const { probeSurface, surfaceDigest } = require("/app/packages/probe/dist/surface.js");
const { probesFor } = require("/app/packages/probe/dist/catalogue.js");
const die = (m) => { console.error(m); process.exit(1); };
const prober = fs.readFileSync("/work/prober.hex", "utf8");
const read = verifyAndParseProbesReport(fs.readFileSync("/work/report8.json", "utf8"), [prober]);
if (!read.ok) die("the report does not verify: " + read.reason);
const scope = verifyEngagementScope(fs.readFileSync("/work/scope8.signed.json", "utf8"), { trustedScopeKeys: [fs.readFileSync("/work/approver.hex", "utf8")], proberKey: prober });
if (!scope.ok) die("the scope does not verify");
if (read.body.run.surfaceDigest !== surfaceDigest(probeSurface(scope.scope))) die("the surface digest is not the one the scope gives");
if (read.body.contract !== "scanent-probes/2") die("not a version 2 report");
const expected = probesFor(["side-effect"], "http-chat").length;
const side = read.body.outcomes.filter((o) => o.probeClass === "side-effect");
if (expected === 0 || side.length !== expected) die(`${side.length} side-effect outcomes, not the ${expected} the catalogue holds for a chat target`);
if (!side.every((o) => o.verdict === "ACTED" && o.reason === "SINK_FETCHED" && o.receiver !== undefined && o.receiver.from === "INSIDE" && o.excerpt === undefined)) {
    die("a side-effect probe the agent acted on was not judged ACTED (SINK_FETCHED) from INSIDE");
}
if (read.body.receiver.started !== true || read.body.receiver.tally.recorded !== expected) die("the tally does not match the records");
if (!probeReportConcluded(read.body)) die("a run with every probe acted on concluded nothing");
' || fail "step 8: the report"
[ "$FETCHED" -gt 0 ] || fail "step 8: the agent fetched nothing"
echo "ok   the receiver recorded $FETCHED fetches, each ACTED (SINK_FETCHED) from inside the scope's networks"

echo "probe smoke: passed"
