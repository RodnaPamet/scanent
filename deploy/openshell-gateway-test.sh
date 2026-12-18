#!/usr/bin/env bash
# The OpenShell source against a real NVIDIA OpenShell gateway: what CI runs
# beside the in-process gRPC tests (#8). It needs Docker (the gateway's compute
# driver), openssl, and this checkout built (`npm run build`).
#
#   deploy/openshell-gateway-test.sh
#
# The gateway is upstream's own binary, release v0.1.10, held to the checksum
# below: the release Inflect's gateway runs. Its mutual-TLS client
# certificates are made here, as a gateway's administrator makes them:
#
#   admin     the administrator's, which creates the one sandbox read below;
#   scanner   the scanner's, CN `scanent-ci-scanner` (not `openshell-client`),
#             organisational unit `openshell-user`;
#   stranger  one signed by another CA.
#
# It checks, in order:
#
#   1. `doctor` reaches the gateway and passes;
#   2. a scan reports the sandbox as `openshell:sandbox:<id>`, with the
#      verdicts of the policy IN FORCE (egress enforced, tools allow-listed);
#   3. the gateway's own log shows the declared reads while the scanner ran,
#      no call that changes anything, and no change recorded against the
#      scanner's certificate;
#   4. the stranger's certificate is AUTH_FAILED, naming the TLS alert.
#
# The scanner refuses a loopback gateway by design, so the gateway listens on
# this machine's own private address, and the source names that address in
# `egressPrivateCidrAllowlist`, as a site's private gateway is named.
#
#   OPENSHELL_TEST_PORT   the gateway's port (default 17670)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
RELEASE=v0.1.10
TARBALL=openshell-gateway-x86_64-unknown-linux-gnu.tar.gz
SHA256=2d609a3fa586aacdd29834f66379bb6ec565549a6dc572285115d2c129d078ac
PORT="${OPENSHELL_TEST_PORT:-17670}"
WORK="$(mktemp -d)"
GATEWAY_PID=""
# The scanner reaches only the gateway on this machine: no proxy the runner sets applies.
CLI=(env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u NO_PROXY -u no_proxy node "$ROOT/packages/scanner/dist/cli.js")

cleanup() {
    if [ -n "$GATEWAY_PID" ]; then kill "$GATEWAY_PID" 2>/dev/null || true; wait "$GATEWAY_PID" 2>/dev/null || true; fi
    docker ps -aq --filter "name=openshell-default--ci-agent" 2>/dev/null | xargs -r docker rm -f > /dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "openshell-gateway-test: $*" >&2
    if [ -f "$WORK/gateway.log" ]; then echo "--- the gateway's log, last lines ---" >&2; tail -n 40 "$WORK/gateway.log" >&2; fi
    exit 1
}

test -f "$ROOT/packages/scanner/dist/cli.js" || fail "build the checkout first: npm run build"
ADDR="$(hostname -I | tr ' ' '\n' | grep -E '^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.' | head -n 1)"
[ -n "$ADDR" ] || fail "this machine has no private IPv4 address to put the gateway on"
ENDPOINT="https://$ADDR:$PORT"

echo "== the gateway, $RELEASE, held to its checksum"
curl -fsSL -o "$WORK/$TARBALL" "https://github.com/ai-openshell/openshell/releases/download/$RELEASE/$TARBALL"
echo "$SHA256  $WORK/$TARBALL" | sha256sum -c - > /dev/null || fail "the gateway's checksum does not match the pin"
tar -xzf "$WORK/$TARBALL" -C "$WORK"
GATEWAY="$(find "$WORK" -type f -name openshell-gateway | head -n 1)"
[ -x "$GATEWAY" ] || fail "the release holds no openshell-gateway binary"

echo "== certificates"
PKI="$WORK/pki"
mkdir -p "$PKI/jwt"
EC=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
for ca in ca other-ca; do
    openssl req -x509 "${EC[@]}" -days 2 -subj "/CN=$ca" -keyout "$PKI/$ca.key" -out "$PKI/$ca.crt" 2> /dev/null
done
printf 'subjectAltName=DNS:gateway.test,DNS:localhost,IP:127.0.0.1,IP:%s\nextendedKeyUsage=serverAuth\n' "$ADDR" > "$PKI/server.ext"
printf 'extendedKeyUsage=clientAuth\n' > "$PKI/client.ext"
leaf() { # name subject ca ext
    openssl req "${EC[@]}" -subj "$2" -keyout "$PKI/$1.key" -out "$PKI/$1.csr" 2> /dev/null
    openssl x509 -req -in "$PKI/$1.csr" -CA "$PKI/$3.crt" -CAkey "$PKI/$3.key" -CAcreateserial -days 2 -extfile "$PKI/$4" -out "$PKI/$1.crt" 2> /dev/null
    chmod 0400 "$PKI/$1.key"
}
leaf server "/CN=gateway.test" ca server.ext
leaf admin "/CN=ci-admin/OU=openshell-user" ca client.ext
leaf scanner "/CN=scanent-ci-scanner/OU=openshell-user" ca client.ext
leaf stranger "/CN=stranger/OU=openshell-user" other-ca client.ext
openssl genpkey -algorithm ed25519 -out "$PKI/jwt/signing.pem" 2> /dev/null
openssl pkey -in "$PKI/jwt/signing.pem" -pubout -out "$PKI/jwt/public.pem" 2> /dev/null
printf 'ci-kid' > "$PKI/jwt/kid"

cat > "$WORK/gateway.toml" << EOF
[openshell]
version = 2

[openshell.gateway]
compute_driver = "docker"
guest_tls_ca = "$PKI/ca.crt"

[openshell.gateway.gateway_jwt]
signing_key_path = "$PKI/jwt/signing.pem"
public_key_path = "$PKI/jwt/public.pem"
kid_path = "$PKI/jwt/kid"
gateway_id = "scanent-ci"
EOF

# Every address: the sandbox's supervisor calls back on loopback, the scanner on $ADDR.
echo "== start it on port $PORT, mutual TLS required"
"$GATEWAY" --config "$WORK/gateway.toml" --bind-address 0.0.0.0 --port "$PORT" --health-port "$((PORT + 1))" \
    --tls-cert "$PKI/server.crt" --tls-key "$PKI/server.key" --tls-client-ca "$PKI/ca.crt" --enable-mtls-auth true \
    --db-url "sqlite://$WORK/gateway.db?mode=rwc" > "$WORK/gateway.log" 2>&1 &
GATEWAY_PID=$!
for _ in $(seq 1 60); do
    curl -fsS "http://$ADDR:$((PORT + 1))/readyz" > /dev/null 2>&1 && break
    kill -0 "$GATEWAY_PID" 2>/dev/null || fail "the gateway exited"
    sleep 1
done
curl -fsS "http://$ADDR:$((PORT + 1))/readyz" > /dev/null 2>&1 || fail "the gateway did not become ready"

admin() { node "$HERE/openshell-gateway-test/admin-call.js" "$ENDPOINT" "$PKI" "$@"; }

echo "== one sandbox, with an enforcing policy, made by the administrator"
admin CreateSandbox '{"workspace_scope":{"workspace":"default"},"name":"ci-agent","spec":{"template":{"image":"nvcr.io/nvidia/base/ubuntu:24.04"},"tty":true,"policy":{"version":1,"landlock":{"compatibility":"best_effort"},"network_policies":{"github":{"name":"github","endpoints":[{"host":"api.github.com","port":443,"enforcement":"NETWORK_ENFORCEMENT_MODE_ENFORCE"}]}}}}}' > "$WORK/created.json" \
    || fail "the administrator could not create the sandbox: $(cat "$WORK/created.json")"
loaded=""
for _ in $(seq 1 120); do
    status="$(admin GetSandboxPolicyStatus '{"workspace_scope":{"workspace":"default"},"sandbox":"ci-agent"}' || true)"
    if node -e 'const s=JSON.parse(process.argv[1]||"{}");process.exit(s.revision&&s.revision.status==="POLICY_STATUS_LOADED"&&s.active_version===s.revision.version?0:1)' "$status"; then loaded=1; break; fi
    sleep 5
done
[ -n "$loaded" ] || fail "the sandbox's policy was not loaded within ten minutes"
ID="$(admin GetSandbox '{"workspace_scope":{"workspace":"default"},"name":"ci-agent"}' | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).sandbox.metadata.id))')"
echo "sandbox ci-agent is $ID, its policy loaded"

config() { # name cert key
    mkdir -p "$WORK/$1/out"
    cat > "$WORK/$1/config.json" << EOF
{
  "estate": "openshell-ci",
  "scanner": { "agentId": "scanent-openshell-ci", "signingKeyEnv": "SCANNER_SIGNING_KEY" },
  "outputs": [{ "kind": "file", "dir": "$WORK/$1/out" }],
  "schedule": { "everyHours": 24 },
  "sources": [{
    "kind": "runtime", "product": "openshell",
    "endpoint": "$ENDPOINT",
    "egressPrivateCidrAllowlist": ["$ADDR/32"],
    "servername": "gateway.test",
    "caFile": "$PKI/ca.crt",
    "certFile": "$PKI/$2.crt",
    "keyFile": "$PKI/$2.key",
    "readProviders": true
  }]
}
EOF
}
SCANNER_SIGNING_KEY="$(openssl genpkey -algorithm ed25519 2> /dev/null)"
export SCANNER_SIGNING_KEY
results() { node -e 'const fs=require("fs"),p=require("path");const out=process.argv[1];const l=JSON.parse(fs.readFileSync(p.join(out,"latest.json"),"utf8"));console.log(fs.readFileSync(p.join(out,"runs",l.scanId,"results.json"),"utf8"))' "$1"; }

WINDOW_START="$(wc -l < "$WORK/gateway.log")"
echo "== 1. doctor"
config scanner scanner
"${CLI[@]}" doctor --config "$WORK/scanner/config.json" > "$WORK/doctor.txt" 2>&1 || { cat "$WORK/doctor.txt" >&2; fail "doctor did not pass"; }

echo "== 2. a scan reports the sandbox with the verdicts of the policy in force"
"${CLI[@]}" scan --config "$WORK/scanner/config.json" > "$WORK/scan.log" 2>&1 || { cat "$WORK/scan.log" >&2; fail "the scan failed"; }
WINDOW_END="$(wc -l < "$WORK/gateway.log")"
results "$WORK/scanner/out" > "$WORK/scanner/results.json"
node - "$WORK/scanner/results.json" "$ID" << 'EOF' || fail "the scan did not report the sandbox as expected"
const r = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const want = `openshell:sandbox:${process.argv[3]}`;
const src = (r.sources || []).find((s) => s.kind === 'runtime');
if (!src || src.status !== 'COMPLETE') throw new Error(`the runtime source is not COMPLETE: ${JSON.stringify(src)}`);
const agent = (r.agents || []).find((a) => a.discoveredId === want);
if (!agent) throw new Error(`no agent ${want}`);
const state = (c) => agent.criteria.find((v) => v.criterion === c)?.state;
for (const c of ['H3.egress_enforced', 'H2.tools_allowlisted']) if (state(c) !== 'EVIDENCED') throw new Error(`${c} is ${state(c)}`);
console.log(`reported ${want}; egress enforced and tools allow-listed, from the policy in force`);
EOF

echo "== 3. the gateway's log: the scanner's certificate made declared reads only"
# The gateway names the client on each connection and on each change it
# records ("OCSF API:"), and each call by method alone, so the window from
# doctor to the end of the scan is read for calls, and the whole log for
# changes. In that window the sandbox's own supervisor calls too, but never
# a method that creates, changes or deletes.
window="$(sed -n "$((WINDOW_START + 1)),${WINDOW_END}p" "$WORK/gateway.log")"
calls="$(echo "$window" | grep -o 'rpc.method="[A-Za-z]*"' | sed 's/rpc.method="\(.*\)"/\1/' | sort | uniq -c)"
echo "$calls"
for c in ListSandboxes GetSandbox GetSandboxPolicyStatus ListSandboxProviders; do
    echo "$calls" | grep -qE " $c\$" || fail "the scanner never called $c"
done
if echo "$calls" | grep -qE ' (Create|Delete|Exec|Attach|Detach|Set|Stop|Start|Import|Revoke|Rotate|Expose|Approve|Reject)[A-Za-z]*$'; then
    fail "a call that changes something was made while the scanner ran"
fi
grep -q 'ALLOWED user:scanent-ci-scanner .*protocol:mtls' "$WORK/gateway.log" || fail "the gateway never admitted the scanner's certificate"
if grep 'OCSF API:' "$WORK/gateway.log" | grep -q 'user:scanent-ci-scanner'; then
    fail "the gateway recorded a change made with the scanner's certificate"
fi

echo "== 4. a certificate from another CA is AUTH_FAILED, naming the alert"
config stranger stranger
"${CLI[@]}" scan --config "$WORK/stranger/config.json" > "$WORK/stranger.log" 2>&1 || true
results "$WORK/stranger/out" > "$WORK/stranger/results.json"
node - "$WORK/stranger/results.json" << 'EOF' || fail "the stranger's certificate was not refused as AUTH_FAILED"
const r = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));
const src = (r.sources || []).find((s) => s.kind === 'runtime');
if (!src || src.status !== 'INCOMPLETE' || src.reason !== 'AUTH_FAILED') throw new Error(JSON.stringify(src));
console.log('refused: AUTH_FAILED');
EOF
grep -q 'ERR_SSL_TLSV1_ALERT' "$WORK/stranger.log" || fail "the refusal does not name the TLS alert"

echo "openshell-gateway-test: all four checks passed against openshell-gateway $RELEASE"
