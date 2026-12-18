#!/usr/bin/env bash
# run-demo.sh boots a mock Microsoft Entra ID (tenant metadata, keys and
# the managed-identity token endpoint) and an omega server wired to it
# via --azure-msi-attest. It then:
#
#   1. gets an access token for omega's audience from the mock token
#      endpoint, as a VM would from IMDS, and posts it with a CSR to
#      POST /v1/attest/azure-msi;
#   2. asserts the SPIFFE ID was rendered from the token's xms_mirid
#      and that the leaf chains to /v1/bundle and carries it;
#   3. gets a token for Azure Resource Manager instead and asserts 401.

set -euo pipefail

DEMO_DIR="${DEMO_DIR:-/tmp/omega-azure-msi-demo}"
SERVER_PORT="${SERVER_PORT:-18591}"
ENTRA_PORT="${ENTRA_PORT:-18590}"
TRUST_DOMAIN="${TRUST_DOMAIN:-omega.demo}"
TENANT="00000000-0000-4000-8000-0000000000aa"
AUDIENCE="api://omega-demo"

cleanup() {
	[[ -f "$DEMO_DIR/server.pid" ]] && kill "$(cat "$DEMO_DIR/server.pid")" 2>/dev/null || true
	[[ -f "$DEMO_DIR/entra.pid" ]] && kill "$(cat "$DEMO_DIR/entra.pid")" 2>/dev/null || true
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
ENTRA="http://127.0.0.1:$ENTRA_PORT"

echo "[demo] building mock-entra"
go -C "$EXAMPLE_DIR/mock-entra" build -o "$DEMO_DIR/mock-entra" .

echo "[demo] starting mock Entra ID on $ENTRA"
"$DEMO_DIR/mock-entra" --addr "127.0.0.1:$ENTRA_PORT" --tenant "$TENANT" >"$DEMO_DIR/entra.log" 2>&1 &
echo $! >"$DEMO_DIR/entra.pid"
wait_for_url "$ENTRA/healthz" "$DEMO_DIR/entra.log"

echo "[demo] starting omega server on :$SERVER_PORT (azure-msi-attest)"
omega server \
	--http-addr "127.0.0.1:$SERVER_PORT" \
	--trust-domain "$TRUST_DOMAIN" \
	--data-dir "$DEMO_DIR/server" \
	--azure-msi-attest \
	--azure-msi-tenant "$TENANT" \
	--azure-msi-audience "$AUDIENCE" \
	--azure-msi-authority "$ENTRA" \
	--azure-msi-svid-template "spiffe://$TRUST_DOMAIN/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_type}/{resource_name}" \
	>"$DEMO_DIR/server.log" 2>&1 &
echo $! >"$DEMO_DIR/server.pid"
wait_for_url "http://127.0.0.1:$SERVER_PORT/healthz" "$DEMO_DIR/server.log"

openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO_DIR/wl.key" 2>/dev/null
openssl req -new -key "$DEMO_DIR/wl.key" -subj "/CN=omega-demo-vm" -out "$DEMO_DIR/wl.csr" 2>/dev/null

# attest gets a token for resource $1 from the mock IMDS endpoint, posts
# it with the CSR and prints the HTTP status; the body lands in
# $DEMO_DIR/attest.json.
attest() {
	curl -fsS -G -H 'Metadata: true' "$ENTRA/metadata/identity/oauth2/token" \
		--data-urlencode 'api-version=2018-02-01' --data-urlencode "resource=$1" >"$DEMO_DIR/token.json"
	python3 -c "
import json, sys
print(json.dumps({'token': json.load(open(sys.argv[1]))['access_token'], 'csr': open(sys.argv[2]).read()}))
" "$DEMO_DIR/token.json" "$DEMO_DIR/wl.csr" >"$DEMO_DIR/attest-req.json"
	curl -sS -o "$DEMO_DIR/attest.json" -w '%{http_code}' \
		-X POST "http://127.0.0.1:$SERVER_PORT/v1/attest/azure-msi" \
		-H 'content-type: application/json' --data @"$DEMO_DIR/attest-req.json"
}

fail() {
	echo "[demo] FAIL: $1"
	echo "       body: $(cat "$DEMO_DIR/attest.json" 2>/dev/null)"
	echo "       server.log tail:"; tail -20 "$DEMO_DIR/server.log" | sed 's/^/       /'
	exit 1
}

echo "[demo] enrolling with a managed-identity token for $AUDIENCE"
STATUS=$(attest "$AUDIENCE")
[[ "$STATUS" == "200" ]] || fail "attestation returned HTTP $STATUS"

WANT_ID="spiffe://$TRUST_DOMAIN/azure/00000000-0000-4000-8000-0000000000cc/rg-demo/microsoft.managedidentity/userassignedidentities/web-id"
GOT_ID=$(python3 -c 'import sys, json; print(json.load(open(sys.argv[1]))["spiffe_id"])' "$DEMO_DIR/attest.json")
[[ "$GOT_ID" == "$WANT_ID" ]] || fail "spiffe_id $GOT_ID, want $WANT_ID"

python3 -c 'import sys, json; print(json.load(open(sys.argv[1]))["svid"], end="")' "$DEMO_DIR/attest.json" >"$DEMO_DIR/leaf.pem"
curl -fsS "http://127.0.0.1:$SERVER_PORT/v1/bundle" >"$DEMO_DIR/bundle.pem"
openssl verify -CAfile "$DEMO_DIR/bundle.pem" "$DEMO_DIR/leaf.pem" >"$DEMO_DIR/verify.log" 2>&1 \
	|| fail "leaf does not chain to /v1/bundle: $(cat "$DEMO_DIR/verify.log")"
openssl x509 -in "$DEMO_DIR/leaf.pem" -noout -text | grep -q "URI:$WANT_ID" \
	|| fail "leaf does not carry URI:$WANT_ID"

echo "[demo] presenting a token for Azure Resource Manager instead"
STATUS=$(attest "https://management.azure.com/")
[[ "$STATUS" == "401" ]] || fail "token for another resource returned HTTP $STATUS, want 401"

echo "[demo] success"
echo "[demo]   spiffe_id: $WANT_ID"
echo "[demo]   token for another audience refused with 401"
