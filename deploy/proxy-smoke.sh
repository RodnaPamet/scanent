#!/usr/bin/env bash
# The scanner behind a site's own forward proxy, for real: what CI runs against
# the image it has just built (#18). It builds nothing.
#
#   deploy/proxy-smoke.sh <image>
#
# The scanner runs on a network with no way out (`--internal`), and reaches an
# MCP server on a second network only through a third-party proxy on both,
# named to it the way a site names one: HTTPS_PROXY, read by Node's own client
# because the image sets NODE_USE_ENV_PROXY=1. As at a site, the scanner's
# machine can resolve the server's name (`--add-host`) but has no route to it:
# beside any proxy but scanent's own it checks a named host's address itself
# (docs/scanner.md, "Proxy"), and the server's private range is on the
# source's `egressPrivateCidrAllowlist`. It checks, in order:
#
#   1. Squid, the common corporate forward proxy, demanding Basic
#      authentication: with the credentials in HTTPS_PROXY the scan reads the
#      server's tools and reports the `mcp` source COMPLETE, and Squid's log
#      shows the one CONNECT, made by that user;
#   2. the same Squid with the wrong password: Squid answers 407 and the source
#      is INCOMPLETE, never COMPLETE with no tools;
#   3. mitmproxy inspecting TLS, as a proxy that re-signs every site with the
#      site's own authority does: with that authority given to the scanner in
#      NODE_EXTRA_CA_CERTS the source is COMPLETE, and the proxy saw the three
#      declared messages in the clear;
#   4. the same proxy without its authority given: the source is INCOMPLETE
#      (UNREACHABLE) and the server was asked nothing;
#   5. no proxy running at all: the source is INCOMPLETE (UNREACHABLE);
#   6. Squid again, with the machine unable to resolve the server's name: the
#      source is INCOMPLETE (UNREACHABLE, "did not resolve"), as documented:
#      the scanner never hands its address check to a proxy it did not ship.
#
# The two proxies are pinned by digest below. The stand-in MCP server is
# `smoke-mcp-server.js`, run from the image, as in step 11 of smoke.sh.
#
#   CONTAINER_RUNTIME    docker (default) or podman
set -euo pipefail

IMAGE="${1:?usage: proxy-smoke.sh <image>}"
RUNTIME="${CONTAINER_RUNTIME:-docker}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SQUID_IMAGE="docker.io/ubuntu/squid@sha256:6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029"
MITM_IMAGE="docker.io/mitmproxy/mitmproxy@sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4"
MCP_HOST=mcp.smoke.example
OUTER_SUBNET="${PROXY_SMOKE_SUBNET:-172.31.252.0/24}"
MCP_ADDRESS="${OUTER_SUBNET%.0/24}.10"
TAG="scanent-proxy-smoke-$$"
INNER="$TAG-inner"
OUTER="$TAG-outer"
WORK="$(mktemp -d)"

cleanup() {
    "$RUNTIME" rm -f "$TAG-mcp" "$TAG-squid" "$TAG-mitm" > /dev/null 2>&1 || true
    "$RUNTIME" network rm "$INNER" "$OUTER" > /dev/null 2>&1 || true
    rm -rf "$WORK" 2>/dev/null || "$RUNTIME" run --rm -v "$WORK:/w" --entrypoint sh "$SQUID_IMAGE" -c 'rm -rf /w/*' > /dev/null 2>&1 || true
    rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
    echo "FAIL $*" >&2
    exit 1
}
# Squid writes its logs as its own user, mode 0640, so the files are read
# inside its container: a runner that is not root cannot read them on the host.
squid_log() { "$RUNTIME" exec "$TAG-squid" cat "/logs/$1" 2> /dev/null; }

mkdir -m 0755 "$WORK/tls" "$WORK/config" "$WORK/estate" "$WORK/estate/support" "$WORK/squid" "$WORK/mitm"
# Squid drops to its own user, which may open neither the container's stdout nor a root-owned directory.
mkdir -m 0777 "$WORK/squid-logs"

# The server's own authority and certificate, as an estate's internal service would have.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=proxy smoke CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -keyout "$WORK/tls/ca-key.pem" -out "$WORK/tls/ca.pem" > /dev/null 2>&1 || fail "openssl could not make the CA"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$MCP_HOST" \
    -keyout "$WORK/tls/key.pem" -out "$WORK/tls/server.csr" > /dev/null 2>&1 || fail "openssl could not make the server key"
printf 'subjectAltName=DNS:%s\n' "$MCP_HOST" > "$WORK/tls/san.ext"
openssl x509 -req -in "$WORK/tls/server.csr" -CA "$WORK/tls/ca.pem" -CAkey "$WORK/tls/ca-key.pem" -CAcreateserial \
    -days 2 -extfile "$WORK/tls/san.ext" -out "$WORK/tls/cert.pem" > /dev/null 2>&1 || fail "openssl could not sign the server certificate"
chmod 0644 "$WORK/tls/"*.pem

cat > "$WORK/estate/support/agent.py" <<'PY'
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI


@tool
def lookup_order(order_id: str) -> str:
    """Look an order up by its id."""
    return f"order {order_id}"


llm = ChatOpenAI(model="gpt-4o-mini")
tools = [lookup_order]
prompt = ChatPromptTemplate.from_messages([("system", "You are a support agent."), ("human", "{input}")])
support_executor = AgentExecutor(agent=create_tool_calling_agent(llm, tools, prompt), tools=tools)
PY
cat > "$WORK/config/config.json" <<JSON
{
  "estate": "proxy-smoke",
  "scanner": { "agentId": "agt_proxy_smoke", "signingKeyEnv": "SCANNER_SIGNING_KEY" },
  "outputs": [{ "kind": "file", "dir": "/out" }],
  "schedule": { "everyHours": 24 },
  "timeBoxSeconds": 30,
  "sources": [
    { "kind": "code", "product": "langchain", "roots": [{ "label": "estate", "path": "/estate" }] },
    { "kind": "mcp", "servers": [{ "label": "smoke", "url": "https://$MCP_HOST/mcp", "agents": ["code:estate/support/agent.py#support_executor"], "egressPrivateCidrAllowlist": ["$OUTER_SUBNET"] }] }
  ]
}
JSON
chmod -R a+rX "$WORK/config" "$WORK/estate"
SCANNER_SIGNING_KEY="$(openssl genpkey -algorithm ed25519)"
export SCANNER_SIGNING_KEY

"$RUNTIME" network create --internal "$INNER" > /dev/null || fail "could not create the scanner's network"
"$RUNTIME" network create --subnet "$OUTER_SUBNET" "$OUTER" > /dev/null || fail "could not create the outer network"

# The stand-in server, on the outer network only.
"$RUNTIME" run -d --name "$TAG-mcp" --network "$OUTER" --ip "$MCP_ADDRESS" --network-alias "$MCP_HOST" --read-only --cap-drop ALL \
    --security-opt no-new-privileges -e SMOKE_MCP_CERT=/tls/cert.pem -e SMOKE_MCP_KEY=/tls/key.pem \
    -v "$HERE/smoke-mcp-server.js:/smoke/smoke-mcp-server.js:ro" -v "$WORK/tls:/tls:ro" \
    --entrypoint node "$IMAGE" /smoke/smoke-mcp-server.js > /dev/null || fail "the stand-in MCP server did not start"

# Waits until a container's log has a line matching $2.
wait_for() {
    for _ in $(seq 1 60); do
        if "$RUNTIME" logs "$1" 2>&1 | grep -qE "$2"; then return 0; fi
        sleep 0.5
    done
    "$RUNTIME" logs "$1" >&2 || true
    fail "$1 never logged /$2/"
}
wait_for "$TAG-mcp" '^listening 443$'

# One scan from the inner network, through the proxy named by $1 (empty: none), trusting the authority file $2.
# Prints one line: the mcp source's status, its reason, and the server's tools the agent holds.
scan_through() {
    local proxy="$1" ca="$2" resolves="${3:-resolves}"
    local env=(-e SCANNER_SIGNING_KEY -e "NODE_EXTRA_CA_CERTS=/ca/$(basename "$ca")") hosts=()
    [ -n "$proxy" ] && env+=(-e "HTTPS_PROXY=$proxy")
    [ "$resolves" = resolves ] && hosts=(--add-host "$MCP_HOST:$MCP_ADDRESS")
    "$RUNTIME" run --rm --network "$INNER" "${hosts[@]}" --read-only --cap-drop ALL --security-opt no-new-privileges \
        --tmpfs /out "${env[@]}" -v "$WORK/config:/etc/scanent:ro" -v "$WORK/estate:/estate:ro" -v "$(dirname "$ca"):/ca:ro" \
        "$IMAGE" scan --dry-run --config /etc/scanent/config.json > "$WORK/report.jsonl" 2> "$WORK/scan.log" \
        || { cat "$WORK/scan.log" >&2; fail "the scan exited non-zero"; }
    "$RUNTIME" run --rm -i --network none --entrypoint node "$IMAGE" -e '
const reports = require("node:fs").readFileSync(0, "utf8").split("\n").filter((l) => l.length > 0).map((l) => JSON.parse(l));
const signed = reports.find((r) => String((r.body ?? r).contract).startsWith("inflect-agent-harness/"));
const body = signed === undefined ? undefined : signed.body ?? signed;
const source = body === undefined ? undefined : body.population.sources.find((s) => s.kind === "mcp");
const agent = body === undefined ? undefined : body.agents.find((a) => a.discoveredId === "code:estate/support/agent.py#support_executor");
const tools = agent === undefined ? [] : agent.tools.filter((t) => String(t.server).startsWith("https://mcp.smoke.example/")).map((t) => t.name).sort();
console.log([source === undefined ? "ABSENT" : source.status, (source && source.reason) || "-", tools.join(",") || "-"].join(" "));
' < "$WORK/report.jsonl"
}
# Sets ASKED to what the server was asked since the last call, as a sorted list of distinct lines. Not run in
# a subshell: SEEN, the lines already counted, must outlive the call.
SEEN=0
ASKED=""
asked_of_server() {
    local lines
    lines="$("$RUNTIME" logs "$TAG-mcp" 2>/dev/null | grep -v '^listening 443$' || true)"
    ASKED="$(printf '%s\n' "$lines" | tail -n +"$((SEEN + 1))" | grep . | sort -u | tr '\n' ';' || true)"
    SEEN="$(printf '%s\n' "$lines" | grep -c . || true)"
}
COMPLETE="COMPLETE - smoke_close_ticket,smoke_lookup_ticket"

echo "== 1. Squid with Basic authentication"
# A password made for this run, and the URL a site puts in HTTPS_PROXY built from it.
PROXY_PASSWORD="$(openssl rand -hex 16)"
proxy_url() { printf 'http://%s:%s%s%s:3128' "$1" "$2" '@' "$TAG-squid"; }
printf 'scanent:%s\n' "$(openssl passwd -1 "$PROXY_PASSWORD")" > "$WORK/squid/passwd"
cat > "$WORK/squid/squid.conf" <<'CONF'
http_port 3128
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid-smoke/passwd
auth_param basic realm proxy-smoke
acl authenticated proxy_auth REQUIRED
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access deny !authenticated
http_access allow authenticated
http_access deny all
cache deny all
access_log stdio:/logs/access.log squid
cache_log /logs/cache.log
pid_filename none
shutdown_lifetime 0 seconds
CONF
chmod 0644 "$WORK/squid/"*
"$RUNTIME" run -d --name "$TAG-squid" --network "$OUTER" -v "$WORK/squid:/etc/squid-smoke:ro" -v "$WORK/squid-logs:/logs" \
    --entrypoint squid "$SQUID_IMAGE" -N -f /etc/squid-smoke/squid.conf > /dev/null || fail "Squid did not start"
"$RUNTIME" network connect "$INNER" "$TAG-squid" || fail "Squid could not join the scanner's network"
for _ in $(seq 1 60); do squid_log cache.log | grep 'Accepting HTTP Socket connections' > /dev/null && break; sleep 0.5; done
squid_log cache.log | grep 'Accepting HTTP Socket connections' > /dev/null || { squid_log cache.log >&2 || true; "$RUNTIME" logs "$TAG-squid" >&2; fail "Squid did not start listening"; }

got="$(scan_through "$(proxy_url scanent "$PROXY_PASSWORD")" "$WORK/tls/ca.pem")"
[ "$got" = "$COMPLETE" ] || { cat "$WORK/scan.log" >&2; squid_log access.log >&2; fail "through Squid with its credentials the scan read '$got'"; }
squid_log access.log | grep -E "TCP_TUNNEL/200 .* CONNECT $MCP_HOST:443 scanent " > /dev/null \
    || { squid_log access.log >&2; fail "Squid logged no authenticated tunnel to $MCP_HOST"; }
asked_of_server
[ "$ASKED" = "message initialize;message notifications/initialized;message tools/list;" ] || fail "the server was asked: $ASKED"
echo "ok   through Squid, authenticated as scanent: the mcp source is COMPLETE with both tools"

echo "== 2. Squid with the wrong password"
got="$(scan_through "$(proxy_url scanent "not-$PROXY_PASSWORD")" "$WORK/tls/ca.pem")"
case "$got" in INCOMPLETE\ *\ -) ;; *) fail "with the wrong password the scan read '$got', not INCOMPLETE with no tool" ;; esac
squid_log access.log | grep -E "TCP_DENIED/407 .* CONNECT $MCP_HOST:443" > /dev/null \
    || { squid_log access.log >&2; fail "Squid did not log the 407"; }
echo "ok   with the wrong password Squid answered 407 and the source is $got"
"$RUNTIME" rm -f "$TAG-squid" > /dev/null

echo "== 3. a proxy inspecting TLS, its authority given to the scanner"
asked_of_server
chmod 0777 "$WORK/mitm"
# Unbuffered, or mitmdump's log reaches the container's log only when it exits.
# The image's entrypoint renames its user to the mounted folder's owner, which
# fails for a runner's uid with no group of that number in the image; so
# mitmdump runs as the invoking user, its authority in a folder of its own.
"$RUNTIME" run -d --name "$TAG-mitm" --network "$OUTER" -e PYTHONUNBUFFERED=1 -e HOME=/conf \
    --user "$(id -u):$(id -g)" --entrypoint mitmdump -v "$WORK/mitm:/conf" -v "$WORK/tls:/tls:ro" \
    "$MITM_IMAGE" --set confdir=/conf --listen-port 3128 --set ssl_verify_upstream_trusted_ca=/tls/ca.pem --flow-detail 1 > /dev/null \
    || fail "mitmproxy did not start"
"$RUNTIME" network connect "$INNER" "$TAG-mitm" || fail "mitmproxy could not join the scanner's network"
wait_for "$TAG-mitm" 'proxy listening'
for _ in $(seq 1 20); do [ -s "$WORK/mitm/mitmproxy-ca-cert.pem" ] && break; sleep 0.5; done
[ -s "$WORK/mitm/mitmproxy-ca-cert.pem" ] || fail "mitmproxy wrote no authority"
mkdir -m 0755 "$WORK/mitm-ca" && cp "$WORK/mitm/mitmproxy-ca-cert.pem" "$WORK/mitm-ca/corporate-ca.pem" && chmod 0644 "$WORK/mitm-ca/corporate-ca.pem"

got="$(scan_through "http://$TAG-mitm:3128" "$WORK/mitm-ca/corporate-ca.pem")"
[ "$got" = "$COMPLETE" ] || { cat "$WORK/scan.log" >&2; "$RUNTIME" logs "$TAG-mitm" >&2; fail "through the inspecting proxy, its authority given, the scan read '$got'"; }
"$RUNTIME" logs "$TAG-mitm" 2>/dev/null | grep -E "POST https://$MCP_HOST/mcp" > /dev/null \
    || { "$RUNTIME" logs "$TAG-mitm" >&2; fail "the inspecting proxy did not see the requests in the clear"; }
echo "ok   through the inspecting proxy with its authority: the mcp source is COMPLETE, and the proxy read the requests"

echo "== 4. the same proxy, its authority not given"
asked_of_server
got="$(scan_through "http://$TAG-mitm:3128" "$WORK/tls/ca.pem")"
[ "$got" = "INCOMPLETE UNREACHABLE -" ] || { cat "$WORK/scan.log" >&2; fail "with the proxy's authority not given the scan read '$got', not INCOMPLETE UNREACHABLE"; }
asked_of_server
[ -z "$ASKED" ] || fail "the server was asked something through an untrusted proxy: $ASKED"
echo "ok   without the proxy's authority the source is INCOMPLETE (UNREACHABLE) and the server was asked nothing"
"$RUNTIME" rm -f "$TAG-mitm" > /dev/null

echo "== 5. no proxy at all"
got="$(scan_through "" "$WORK/tls/ca.pem")"
[ "$got" = "INCOMPLETE UNREACHABLE -" ] || { cat "$WORK/scan.log" >&2; fail "with no proxy the scan read '$got', not INCOMPLETE UNREACHABLE"; }
echo "ok   with no way out the source is INCOMPLETE (UNREACHABLE)"

echo "== 6. Squid, the machine unable to resolve the server's name"
"$RUNTIME" run -d --name "$TAG-squid" --network "$OUTER" -v "$WORK/squid:/etc/squid-smoke:ro" -v "$WORK/squid-logs:/logs" \
    --entrypoint squid "$SQUID_IMAGE" -N -f /etc/squid-smoke/squid.conf > /dev/null || fail "Squid did not start again"
"$RUNTIME" network connect "$INNER" "$TAG-squid" || fail "Squid could not join the scanner's network again"
for _ in $(seq 1 60); do [ "$(squid_log cache.log | grep -c 'Accepting HTTP Socket connections')" -ge 2 ] && break; sleep 0.5; done
got="$(scan_through "$(proxy_url scanent "$PROXY_PASSWORD")" "$WORK/tls/ca.pem" unresolved)"
[ "$got" = "INCOMPLETE UNREACHABLE -" ] || { cat "$WORK/scan.log" >&2; fail "with no resolver the scan read '$got', not INCOMPLETE UNREACHABLE"; }
grep -q '"detail":"the configured host did not resolve"' "$WORK/scan.log" || { cat "$WORK/scan.log" >&2; fail "the scan did not say the host did not resolve"; }
echo "ok   with no resolver for the name the source is INCOMPLETE (UNREACHABLE, did not resolve): the address check stays the scanner's"

echo "proxy smoke: passed"
