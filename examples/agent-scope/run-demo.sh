#!/usr/bin/env bash
# run-demo.sh: node agents obtain workload SVIDs from a --require-auth
# server, within their --agent-scope (ADR 0032).
#
# Asserts:
#   * a workload mapped to an ID in the agent's scope gets its X.509-SVID
#     and a JWT-SVID through the Workload API, and the issuance is audited
#     with the agent as actor;
#   * a workload mapped to an ID outside the scope is refused
#     (PermissionDenied) and the refusal is audited;
#   * a caller that is not an agent cannot obtain a workload's identity;
#   * an agent cannot obtain another agent's identity or a root admin's;
#   * a caller with no client certificate is refused at the handshake.
set -euo pipefail

DEMO_DIR="${DEMO_DIR:-/tmp/omega-agent-scope-demo}"
SERVER_PORT="${SERVER_PORT:-18097}"
TD=omega.local

cleanup() {
	for p in server agent agent2; do
		[[ -f "$DEMO_DIR/$p.pid" ]] && kill "$(cat "$DEMO_DIR/$p.pid")" 2>/dev/null || true
	done
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# issue NAME [URI-SAN] [IP-SAN]: a leaf signed by the demo CA.
issue() {
	local ext="$DEMO_DIR/pki/$1.ext"
	{
		echo "basicConstraints=CA:FALSE"
		echo "keyUsage=digitalSignature"
		echo "extendedKeyUsage=serverAuth,clientAuth"
		if [[ -n "${2:-}" ]]; then echo "subjectAltName=URI:$2"; fi
		if [[ -n "${3:-}" ]]; then echo "subjectAltName=IP:$3"; fi
	} >"$ext"
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
		-keyout "$DEMO_DIR/pki/$1.key" -out "$DEMO_DIR/pki/$1.csr" 2>/dev/null
	openssl x509 -req -in "$DEMO_DIR/pki/$1.csr" -CA "$DEMO_DIR/pki/ca.pem" -CAkey "$DEMO_DIR/pki/ca.key" \
		-CAcreateserial -days 1 -extfile "$ext" -out "$DEMO_DIR/pki/$1.pem" 2>/dev/null
}

# as NAME curl-args...: call the control plane with NAME's certificate.
as() {
	local who=$1
	shift
	curl -s --cacert "$DEMO_DIR/pki/ca.pem" --cert "$DEMO_DIR/pki/$who.pem" --key "$DEMO_DIR/pki/$who.key" "$@"
}

# request WHO SPIFFE-ID: POST /v1/svid as WHO, print the HTTP status.
request() {
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/" \
		-keyout "$DEMO_DIR/req.key" -out "$DEMO_DIR/req.csr" 2>/dev/null
	jq -n --arg id "$2" --rawfile csr "$DEMO_DIR/req.csr" '{spiffe_id: $id, csr: $csr}' >"$DEMO_DIR/req.json"
	as "$1" -o "$DEMO_DIR/resp.json" -w '%{http_code}' -X POST "$CP/v1/svid" \
		-H 'Content-Type: application/json' --data-binary "@$DEMO_DIR/req.json"
}

# audit_has JQ-FILTER: the control plane's audit chain has a matching row.
audit_has() {
	as root "$CP/v1/audit?since=0&limit=1000" | jq -e "[.items[] | select($1)] | length > 0" >/dev/null
}

wait_socket() {
	for _ in $(seq 1 100); do
		[[ -S "$1" ]] && return 0
		sleep 0.1
	done
	fail "$1 did not appear"
}

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR/pki"
EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../.." && pwd)"

echo "[demo] building omega"
go -C "$REPO_ROOT" build -o "$DEMO_DIR/omega" ./cmd/omega

echo "[demo] issuing a demo CA, the server certificate and client SVIDs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=demo-ca" -days 1 \
	-keyout "$DEMO_DIR/pki/ca.key" -out "$DEMO_DIR/pki/ca.pem" 2>/dev/null
issue server "" 127.0.0.1
issue root "spiffe://$TD/platform/root"
issue agent "spiffe://$TD/nodes/n1"
issue outsider "spiffe://$TD/apps/outsider"

CP="https://127.0.0.1:$SERVER_PORT"
echo "[demo] starting the control plane on :$SERVER_PORT (mTLS, --require-auth, --agent-scope)"
"$DEMO_DIR/omega" server --http-addr "127.0.0.1:$SERVER_PORT" --trust-domain "$TD" --data-dir "$DEMO_DIR/server" \
	--tls-cert "$DEMO_DIR/pki/server.pem" --tls-key "$DEMO_DIR/pki/server.key" --client-ca "$DEMO_DIR/pki/ca.pem" \
	--require-auth --domain-root-admin "spiffe://$TD/platform/root" \
	--agent-scope "agent=spiffe://$TD/nodes/,ids=spiffe://$TD/apps/" >"$DEMO_DIR/server.log" 2>&1 &
echo $! >"$DEMO_DIR/server.pid"
for _ in $(seq 1 100); do
	as root -fsS -o /dev/null "$CP/healthz" 2>/dev/null && break
	sleep 0.1
done
as root -fsS -o /dev/null "$CP/healthz" || fail "control plane did not come up"

# agent NAME SOCKET SPIFFE-ID: an agent authenticated as nodes/n1 that
# maps this user's UID to SPIFFE-ID.
agent() {
	"$DEMO_DIR/omega" agent --socket "$2" --server "$CP" --server-ca "$DEMO_DIR/pki/ca.pem" \
		--client-cert "$DEMO_DIR/pki/agent.pem" --client-key "$DEMO_DIR/pki/agent.key" \
		--map "uid=$(id -u),id=$3" >"$DEMO_DIR/$1.log" 2>&1 &
	echo $! >"$DEMO_DIR/$1.pid"
	wait_socket "$2"
}

echo "[demo] an agent maps this user to spiffe://$TD/apps/web (in scope)"
agent agent "$DEMO_DIR/agent.sock" "spiffe://$TD/apps/web"
"$DEMO_DIR/omega" svid fetch --socket "$DEMO_DIR/agent.sock" --out-dir "$DEMO_DIR/web" >/dev/null \
	|| fail "the workload did not get its X.509-SVID"
id=$(openssl x509 -in "$DEMO_DIR/web/svid.pem" -noout -ext subjectAltName | grep -o 'spiffe://[^, ]*')
[[ "$id" == "spiffe://$TD/apps/web" ]] || fail "SVID is for $id"
openssl verify -CAfile "$DEMO_DIR/web/bundle.pem" "$DEMO_DIR/web/svid.pem" >/dev/null || fail "SVID does not chain to the bundle"
echo "  X.509-SVID  $id"
"$DEMO_DIR/omega" svid jwt-fetch --socket "$DEMO_DIR/agent.sock" --audience demo >"$DEMO_DIR/web.jwt" \
	|| fail "the workload did not get a JWT-SVID"
echo "  JWT-SVID    for audience demo"
audit_has ".kind == \"svid.issue.x509\" and .decision == \"ok\" and .actor == \"spiffe://$TD/nodes/n1\" and .subject == \"spiffe://$TD/apps/web\"" \
	|| fail "the issuance is not audited with the agent as actor"
audit_has ".kind == \"svid.issue.jwt\" and .decision == \"ok\" and .actor == \"spiffe://$TD/nodes/n1\"" \
	|| fail "the JWT-SVID issuance is not audited with the agent as actor"
echo "  audited as svid.issue.x509 / svid.issue.jwt by spiffe://$TD/nodes/n1"

echo "[demo] the same agent maps this user to spiffe://$TD/db/main (out of scope)"
agent agent2 "$DEMO_DIR/agent2.sock" "spiffe://$TD/db/main"
# The Workload API client keeps retrying a refused SVID until its own
# deadline, so this waits for the refusal and then stops the client.
"$DEMO_DIR/omega" svid fetch --socket "$DEMO_DIR/agent2.sock" --out-dir "$DEMO_DIR/db" >"$DEMO_DIR/fetch2.log" 2>&1 &
fetch=$!
refused=""
for _ in $(seq 1 100); do
	if audit_has ".kind == \"svid.issue.x509\" and .decision == \"deny\" and .actor == \"spiffe://$TD/nodes/n1\" and .subject == \"spiffe://$TD/db/main\" and .payload.reason == \"out-of-scope\""; then
		refused=1
		break
	fi
	sleep 0.1
done
kill "$fetch" 2>/dev/null || true
wait "$fetch" 2>/dev/null || true
[[ -n "$refused" ]] || fail "the out-of-scope refusal is not audited"
[[ ! -e "$DEMO_DIR/db/svid.pem" ]] || fail "an out-of-scope workload got an SVID"
echo "  refused, audited as a deny by spiffe://$TD/nodes/n1"

echo "[demo] requests the scope does not allow, straight to the control plane"
[[ "$(request outsider "spiffe://$TD/apps/web")" == 403 ]] || fail "a non-agent caller obtained a workload identity"
echo "  non-agent spiffe://$TD/apps/outsider -> apps/web: 403"
[[ "$(request agent "spiffe://$TD/nodes/n2")" == 403 ]] || fail "the agent obtained another agent's identity"
echo "  agent -> spiffe://$TD/nodes/n2 (another agent): 403"
[[ "$(request agent "spiffe://$TD/platform/root")" == 403 ]] || fail "the agent obtained the root admin's identity"
echo "  agent -> spiffe://$TD/platform/root: 403"
[[ "$(request agent "spiffe://$TD/apps/api")" == 200 ]] || fail "the agent could not obtain an in-scope identity directly"
echo "  agent -> spiffe://$TD/apps/api: 200"
[[ "$(request outsider "spiffe://$TD/apps/outsider")" == 200 ]] || fail "self-renewal refused"
echo "  outsider renews its own identity: 200"
if curl -s -o /dev/null --cacert "$DEMO_DIR/pki/ca.pem" -X POST "$CP/v1/svid" -d '{}'; then
	fail "a caller with no client certificate got through the handshake"
fi
echo "  no client certificate: refused at the handshake"
audit_has ".kind == \"svid.issue.x509\" and .decision == \"deny\" and .actor == \"spiffe://$TD/apps/outsider\" and .payload.reason == \"not-agent\"" \
	|| fail "the non-agent refusal is not audited"

echo
echo "[demo] success - the agent issues within its scope under --require-auth, and nothing else gets through"
