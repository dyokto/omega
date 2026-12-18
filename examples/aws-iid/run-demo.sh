#!/usr/bin/env bash
# run-demo.sh boots a mock EC2 instance metadata service and an omega
# server wired to its region certificate via --aws-iid-attest. It then:
#
#   1. reads the RSA-2048 signed instance identity document from the
#      mock IMDS and posts it with a CSR to POST /v1/attest/aws-iid;
#   2. asserts the SPIFFE ID was rendered from the document and that
#      the leaf chains to /v1/bundle and carries it as its URI SAN;
#   3. posts the same document again and asserts 401;
#   4. "stops and starts" the instance (new pendingTime) and asserts
#      the new document enrolls.

set -euo pipefail

DEMO_DIR="${DEMO_DIR:-/tmp/omega-aws-iid-demo}"
SERVER_PORT="${SERVER_PORT:-18491}"
IMDS_PORT="${IMDS_PORT:-18490}"
TRUST_DOMAIN="${TRUST_DOMAIN:-omega.demo}"
ACCOUNT="111122223333"
REGION="us-east-1"
INSTANCE="i-0demo0000000000001"

cleanup() {
	[[ -f "$DEMO_DIR/server.pid" ]] && kill "$(cat "$DEMO_DIR/server.pid")" 2>/dev/null || true
	[[ -f "$DEMO_DIR/imds.pid" ]] && kill "$(cat "$DEMO_DIR/imds.pid")" 2>/dev/null || true
}
trap cleanup EXIT

wait_for_url() {
	local url="$1" log="$2"
	for _ in $(seq 1 50); do
		if curl -fsS "$url" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.1
	done
	echo "[demo] FAIL: $url did not become ready within 5s"
	[[ -f "$log" ]] && { echo "[demo] log tail ($log):"; tail -20 "$log" | sed 's/^/       /'; }
	exit 1
}

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
IMDS="http://127.0.0.1:$IMDS_PORT"

echo "[demo] building mock-imds"
go -C "$EXAMPLE_DIR/mock-imds" build -o "$DEMO_DIR/mock-imds" .

echo "[demo] starting mock IMDS on $IMDS"
"$DEMO_DIR/mock-imds" --addr "127.0.0.1:$IMDS_PORT" --cert-out "$DEMO_DIR/region-cert.pem" \
	--account "$ACCOUNT" --region "$REGION" --instance "$INSTANCE" >"$DEMO_DIR/imds.log" 2>&1 &
echo $! >"$DEMO_DIR/imds.pid"
wait_for_url "$IMDS/healthz" "$DEMO_DIR/imds.log"

echo "[demo] starting omega server on :$SERVER_PORT (aws-iid-attest)"
omega server \
	--http-addr "127.0.0.1:$SERVER_PORT" \
	--trust-domain "$TRUST_DOMAIN" \
	--data-dir "$DEMO_DIR/server" \
	--aws-iid-attest \
	--aws-iid-cert "$REGION=$DEMO_DIR/region-cert.pem" \
	--aws-iid-account "$ACCOUNT" \
	--aws-iid-svid-template "spiffe://$TRUST_DOMAIN/aws/{account_id}/{region}/{instance_id}" \
	>"$DEMO_DIR/server.log" 2>&1 &
echo $! >"$DEMO_DIR/server.pid"
wait_for_url "http://127.0.0.1:$SERVER_PORT/healthz" "$DEMO_DIR/server.log"

openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO_DIR/wl.key" 2>/dev/null
openssl req -new -key "$DEMO_DIR/wl.key" -subj "/CN=omega-demo-instance" -out "$DEMO_DIR/wl.csr" 2>/dev/null

# attest posts the current rsa2048 document with the CSR and prints
# the HTTP status; the body lands in $DEMO_DIR/attest.json.
attest() {
	curl -fsS "$IMDS/latest/dynamic/instance-identity/rsa2048" >"$DEMO_DIR/rsa2048"
	python3 -c "
import json, sys
print(json.dumps({'rsa2048': open(sys.argv[1]).read(), 'csr': open(sys.argv[2]).read()}))
" "$DEMO_DIR/rsa2048" "$DEMO_DIR/wl.csr" >"$DEMO_DIR/attest-req.json"
	curl -sS -o "$DEMO_DIR/attest.json" -w '%{http_code}' \
		-X POST "http://127.0.0.1:$SERVER_PORT/v1/attest/aws-iid" \
		-H 'content-type: application/json' --data @"$DEMO_DIR/attest-req.json"
}

fail() {
	echo "[demo] FAIL: $1"
	echo "       body: $(cat "$DEMO_DIR/attest.json" 2>/dev/null)"
	echo "       server.log tail:"; tail -20 "$DEMO_DIR/server.log" | sed 's/^/       /'
	exit 1
}

echo "[demo] enrolling with the instance identity document"
STATUS=$(attest)
[[ "$STATUS" == "200" ]] || fail "first attestation returned HTTP $STATUS"

WANT_ID="spiffe://$TRUST_DOMAIN/aws/$ACCOUNT/$REGION/$INSTANCE"
GOT_ID=$(python3 -c 'import sys, json; print(json.load(open(sys.argv[1]))["spiffe_id"])' "$DEMO_DIR/attest.json")
[[ "$GOT_ID" == "$WANT_ID" ]] || fail "spiffe_id $GOT_ID, want $WANT_ID"

python3 -c 'import sys, json; print(json.load(open(sys.argv[1]))["svid"], end="")' "$DEMO_DIR/attest.json" >"$DEMO_DIR/leaf.pem"
curl -fsS "http://127.0.0.1:$SERVER_PORT/v1/bundle" >"$DEMO_DIR/bundle.pem"
openssl verify -CAfile "$DEMO_DIR/bundle.pem" "$DEMO_DIR/leaf.pem" >"$DEMO_DIR/verify.log" 2>&1 \
	|| fail "leaf does not chain to /v1/bundle: $(cat "$DEMO_DIR/verify.log")"
openssl x509 -in "$DEMO_DIR/leaf.pem" -noout -text | grep -q "URI:$WANT_ID" \
	|| fail "leaf does not carry URI:$WANT_ID"

echo "[demo] replaying the same document"
STATUS=$(attest)
[[ "$STATUS" == "401" ]] || fail "replay returned HTTP $STATUS, want 401"

echo "[demo] stopping and starting the instance, then enrolling again"
curl -fsS -X POST "$IMDS/stop-start"
STATUS=$(attest)
[[ "$STATUS" == "200" ]] || fail "attestation after stop-start returned HTTP $STATUS"

echo "[demo] success"
echo "[demo]   spiffe_id: $WANT_ID"
echo "[demo]   replayed document refused with 401"
