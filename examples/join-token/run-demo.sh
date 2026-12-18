#!/usr/bin/env bash
# run-demo.sh: a node agent enrols with a single-use join token.
#
# Asserts:
#   * only a --domain-root-admin may create a join token, and only for an
#     ID under --join-token-id-prefix that is not a root admin's;
#   * the agent redeems the token, with no client certificate, for an
#     SVID with the token's SPIFFE ID, and writes it to --client-cert;
#   * the control plane accepts that SVID: the agent can renew its own
#     identity but not mint another;
#   * the token is spent: a second redemption is refused;
#   * a restarted agent keeps the SVID on disk instead of the token;
#   * creation and redemption are on the audit chain.
set -euo pipefail

DEMO_DIR="${DEMO_DIR:-/tmp/omega-join-token-demo}"
SERVER_PORT="${SERVER_PORT:-18097}"
NODE_ID="spiffe://omega.local/nodes/n1"

cleanup() {
	for p in server agent; do
		[[ -f "$DEMO_DIR/$p.pid" ]] && kill "$(cat "$DEMO_DIR/$p.pid")" 2>/dev/null || true
	done
}
trap cleanup EXIT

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

wait_up() {
	for _ in $(seq 1 100); do
		curl -fsS -o /dev/null "$@" 2>/dev/null && return 0
		sleep 0.1
	done
	echo "FAIL: ${*: -1} did not come up" >&2
	exit 1
}

start_server() { # extra flags...
	"$DEMO_DIR/omega" server --http-addr "127.0.0.1:$SERVER_PORT" --trust-domain omega.local \
		--data-dir "$DEMO_DIR/server" "$@" >>"$DEMO_DIR/server.log" 2>&1 &
	echo $! >"$DEMO_DIR/server.pid"
}

start_agent() {
	"$DEMO_DIR/omega" agent --socket "$DEMO_DIR/agent.sock" --server "$CP" --server-ca "$DEMO_DIR/pki/ca.pem" \
		--client-cert "$DEMO_DIR/agent/agent.pem" --client-key "$DEMO_DIR/agent/agent.key" \
		--join-token-file "$DEMO_DIR/agent/token" --map "uid=$(id -u),id=spiffe://omega.local/media/web" \
		>>"$DEMO_DIR/agent.log" 2>&1 &
	echo $! >"$DEMO_DIR/agent.pid"
}

stop() { kill "$(cat "$DEMO_DIR/$1.pid")"; wait "$(cat "$DEMO_DIR/$1.pid")" 2>/dev/null || true; rm -f "$DEMO_DIR/$1.pid"; }

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR/pki" "$DEMO_DIR/agent"
EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../.." && pwd)"

echo "[demo] building omega"
go -C "$REPO_ROOT" build -o "$DEMO_DIR/omega" ./cmd/omega

echo "[demo] issuing a demo CA, the server certificate and a root admin SVID"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=demo-ca" -days 1 \
	-keyout "$DEMO_DIR/pki/ca.key" -out "$DEMO_DIR/pki/ca.pem" 2>/dev/null
issue server "" 127.0.0.1
issue root spiffe://omega.local/platform/root
issue bob spiffe://omega.local/people/bob

# The agent's SVID comes from Omega's own CA, so the listener must trust
# it as well as the demo CA. Boot once to create that CA.
echo "[demo] creating Omega's CA"
start_server
wait_up "http://127.0.0.1:$SERVER_PORT/healthz"
curl -fsS "http://127.0.0.1:$SERVER_PORT/v1/bundle" >"$DEMO_DIR/pki/omega-ca.pem"
stop server
cat "$DEMO_DIR/pki/ca.pem" "$DEMO_DIR/pki/omega-ca.pem" >"$DEMO_DIR/pki/client-ca.pem"

CP="https://127.0.0.1:$SERVER_PORT"
echo "[demo] starting the control plane (--require-auth, optional client certificates)"
# --client-cert-optional lets the agent reach POST /v1/attest/join-token
# before it has a certificate (ADR 0012).
start_server --tls-cert "$DEMO_DIR/pki/server.pem" --tls-key "$DEMO_DIR/pki/server.key" \
	--client-ca "$DEMO_DIR/pki/client-ca.pem" --client-cert-optional \
	--require-auth --domain-root-admin spiffe://omega.local/platform/root \
	--join-token-id-prefix spiffe://omega.local/nodes/
wait_up --cacert "$DEMO_DIR/pki/ca.pem" "$CP/healthz"

join_token() { # NAME (the client certificate to present) [SPIFFE-ID] -> output of join-token create
	"$DEMO_DIR/omega" join-token create --server "$CP" --server-ca "$DEMO_DIR/pki/ca.pem" \
		--client-cert "$DEMO_DIR/pki/$1.pem" --client-key "$DEMO_DIR/pki/$1.key" \
		--spiffe-id "${2:-$NODE_ID}" --ttl 5m
}

echo "[demo] creating a join token"
if join_token bob >/dev/null 2>&1; then
	echo "FAIL: a caller that is not a root admin created a join token" >&2; exit 1
fi
echo "  as bob (not a root admin) -> refused"
for id in spiffe://omega.local/platform/root spiffe://omega.local/people/bob; do
	if join_token root "$id" >/dev/null 2>&1; then
		echo "FAIL: a join token was created for $id" >&2; exit 1
	fi
done
echo "  for the root admin's ID, or outside --join-token-id-prefix -> refused"
TOKEN=$(join_token root | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
[[ -n "$TOKEN" ]] || { echo "FAIL: no token" >&2; exit 1; }
echo "  as the root admin         -> token for $NODE_ID"
(umask 077 && printf '%s\n' "$TOKEN" >"$DEMO_DIR/agent/token")

echo "[demo] starting the agent with --join-token-file"
start_agent
for _ in $(seq 1 100); do
	[[ -s "$DEMO_DIR/agent/agent.pem" ]] && break
	sleep 0.1
done
[[ -s "$DEMO_DIR/agent/agent.pem" ]] || { echo "FAIL: the agent wrote no SVID" >&2; cat "$DEMO_DIR/agent.log" >&2; exit 1; }
openssl x509 -in "$DEMO_DIR/agent/agent.pem" -noout -ext subjectAltName | grep -q "URI:$NODE_ID" \
	|| { echo "FAIL: the agent SVID is not for $NODE_ID" >&2; exit 1; }
sleep 0.5
kill -0 "$(cat "$DEMO_DIR/agent.pid")" 2>/dev/null || { echo "FAIL: the agent exited" >&2; cat "$DEMO_DIR/agent.log" >&2; exit 1; }
echo "  agent SVID: $NODE_ID, from Omega's CA"

# as_agent: call the control plane with the agent's own SVID.
as_agent() { curl -s --cacert "$DEMO_DIR/pki/ca.pem" --cert "$DEMO_DIR/agent/agent.pem" --key "$DEMO_DIR/agent/agent.key" "$@"; }
csr() {
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=x" -keyout /dev/null 2>/dev/null \
		| awk '{printf "%s\\n", $0}'
}
code=$(as_agent -o /dev/null -w '%{http_code}' -X POST "$CP/v1/svid" -H 'Content-Type: application/json' \
	-d "{\"spiffe_id\":\"$NODE_ID\",\"csr\":\"$(csr)\"}")
[[ "$code" == 200 ]] || { echo "FAIL: the agent could not renew its own SVID ($code)" >&2; exit 1; }
echo "  renew its own ID with it               -> 200"
code=$(as_agent -o /dev/null -w '%{http_code}' -X POST "$CP/v1/svid" -H 'Content-Type: application/json' \
	-d "{\"spiffe_id\":\"spiffe://omega.local/platform/root\",\"csr\":\"$(csr)\"}")
[[ "$code" == 403 ]] || { echo "FAIL: the agent minted another identity ($code)" >&2; exit 1; }
echo "  mint the root admin's ID with it       -> 403"

echo "[demo] redeeming the same token again"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$DEMO_DIR/pki/ca.pem" -X POST "$CP/v1/attest/join-token" \
	-H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\",\"csr\":\"$(csr)\"}")
[[ "$code" == 401 ]] || { echo "FAIL: a spent token was accepted ($code)" >&2; exit 1; }
echo "  -> 401"

echo "[demo] restarting the agent with the spent token"
stop agent
start_agent
for _ in $(seq 1 50); do
	grep -q "using the SVID in --client-cert" "$DEMO_DIR/agent.log" && break
	sleep 0.1
done
grep -q "using the SVID in --client-cert" "$DEMO_DIR/agent.log" \
	|| { echo "FAIL: the restarted agent did not keep its SVID" >&2; cat "$DEMO_DIR/agent.log" >&2; exit 1; }
kill -0 "$(cat "$DEMO_DIR/agent.pid")" || { echo "FAIL: the restarted agent exited" >&2; exit 1; }
echo "  keeps the SVID on disk; the token is not sent"

echo "[demo] checking the audit chain"
audit=$(curl -fsS --cacert "$DEMO_DIR/pki/ca.pem" --cert "$DEMO_DIR/pki/root.pem" --key "$DEMO_DIR/pki/root.key" "$CP/v1/audit?since=0")
for want in '"kind":"join_token.create","actor":"spiffe://omega.local/people/bob"' \
	'"kind":"attest.join_token"' '"reason":"spiffe_id is a --domain-root-admin"'; do
	grep -q "$want" <<<"$audit" || { echo "FAIL: audit has no $want" >&2; exit 1; }
done
n=$(grep -o '"kind":"attest.join_token"' <<<"$audit" | wc -l | tr -d ' ')
[[ "$n" == 2 ]] || { echo "FAIL: want 2 attest.join_token rows (ok, deny), got $n" >&2; exit 1; }
echo "  join_token.create (deny rows, then ok for root) and attest.join_token (ok, deny)"

echo
echo "[demo] success - the agent enrolled once with a join token and authenticates with its own SVID"
