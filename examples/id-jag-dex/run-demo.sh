#!/usr/bin/env bash
# run-demo.sh: the id-jag demo with Dex, a real IdP, issuing the ID-JAG.
#
# Builds Dex at a pinned commit, signs alice in through its password
# grant, exchanges her ID token there for an ID-JAG addressed to omega,
# and redeems it at omega with the agent's JWT-SVID.
#
# Asserts:
#   * the tool sees the chain [alice, claude-code], where alice is Dex's
#     subject for alice@example.com rendered through the IdP template;
#   * Dex's own ID token presented as the grant, and the ID-JAG presented
#     by a different agent, are both rejected with invalid_grant;
#   * ema-app, a client_id registered with --id-jag-client, does the same
#     with private_key_jwt and gets the chain [alice, agents/ema-app];
#   * the audit log has two token.id_jag allow rows and four deny rows, and the
#     chain still verifies.
set -euo pipefail

# Dex issues ID-JAGs from dexidp/dex#4611 on; no release has it yet.
DEX_REPO="${DEX_REPO:-https://github.com/dexidp/dex.git}"
DEX_REF="${DEX_REF:-68029d976effc9ab9a31e5659f1c90706c2a16ad}"

DEMO_DIR="${DEMO_DIR:-/tmp/omega-id-jag-dex-demo}"
SERVER_PORT="${SERVER_PORT:-18099}"
DEX_PORT="${DEX_PORT:-15556}"
TOOL_PORT="${TOOL_PORT:-19002}"
ISSUER="https://omega.demo.local"
DEX_ISSUER="http://127.0.0.1:$DEX_PORT/dex"
# Dex's sub is its own encoding of (user ID, connector ID), here
# ("alice", "local").
DEX_SUB="CgVhbGljZRIFbG9jYWw"
ALICE="spiffe://omega.local/humans/dex/$DEX_SUB"
AGENT="spiffe://omega.local/agents/claude-code"
EMA_AGENT="spiffe://omega.local/agents/ema-app"

cleanup() {
	for p in server dex tool; do
		[[ -f "$DEMO_DIR/$p.pid" ]] && kill "$(cat "$DEMO_DIR/$p.pid")" 2>/dev/null || true
	done
}
trap cleanup EXIT

wait_up() {
	for _ in $(seq 1 100); do
		curl -fsS -o /dev/null "$1" 2>/dev/null && return 0
		sleep 0.1
	done
	echo "FAIL: $1 did not come up" >&2
	exit 1
}

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"
EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../.." && pwd)"

echo "[demo] building Dex at $DEX_REF"
git init -q "$DEMO_DIR/dex-src"
git -C "$DEMO_DIR/dex-src" fetch -q --depth 1 "$DEX_REPO" "$DEX_REF"
git -C "$DEMO_DIR/dex-src" checkout -q FETCH_HEAD
# Dex may need a newer Go than omega; let the go command fetch it.
GOTOOLCHAIN=auto go -C "$DEMO_DIR/dex-src" build -o "$DEMO_DIR/dex" ./cmd/dex

echo "[demo] building omega + demo binaries"
go -C "$REPO_ROOT" build -o "$DEMO_DIR/omega" ./cmd/omega
go -C "$REPO_ROOT" build -o "$DEMO_DIR/client" ./examples/id-jag/client
go -C "$REPO_ROOT" build -o "$DEMO_DIR/tool-server" ./examples/mcp-a2a-delegation/tool-server

# ema-app's key pair: the client signs with the private half, omega
# reads the public half through --id-jag-client.
"$DEMO_DIR/client" --gen-key "$DEMO_DIR/ema-app"

echo "[demo] starting Dex on :$DEX_PORT"
sed "s/DEX_PORT/$DEX_PORT/g" "$EXAMPLE_DIR/dex.yaml" >"$DEMO_DIR/dex.yaml"
"$DEMO_DIR/dex" serve "$DEMO_DIR/dex.yaml" >"$DEMO_DIR/dex.log" 2>&1 &
echo $! >"$DEMO_DIR/dex.pid"
wait_up "$DEX_ISSUER/.well-known/openid-configuration"

echo "[demo] starting omega on :$SERVER_PORT (trusting Dex for ID-JAGs; dev-mode client binding)"
"$DEMO_DIR/omega" server \
	--http-addr "127.0.0.1:$SERVER_PORT" \
	--trust-domain omega.local \
	--issuer-url "$ISSUER" \
	--data-dir "$DEMO_DIR/server" \
	--policy-dir "$REPO_ROOT/examples/id-jag/policies" \
	--id-jag-insecure-client-binding \
	--id-jag-idp "name=dex,issuer=$DEX_ISSUER,template=spiffe://omega.local/humans/{idp}/{sub}" \
	--id-jag-client "client_id=ema-app,spiffe_id=$EMA_AGENT,jwks_file=$DEMO_DIR/ema-app.jwks.json" \
	>"$DEMO_DIR/server.log" 2>&1 &
echo $! >"$DEMO_DIR/server.pid"
wait_up "http://127.0.0.1:$SERVER_PORT/healthz"

echo "[demo] starting tool-server on :$TOOL_PORT"
"$DEMO_DIR/tool-server" \
	--addr "127.0.0.1:$TOOL_PORT" \
	--jwks-url "http://127.0.0.1:$SERVER_PORT/v1/jwt/bundle" \
	--audience "mcp://github-issue" \
	>"$DEMO_DIR/tool.log" 2>&1 &
echo $! >"$DEMO_DIR/tool.pid"
wait_up "http://127.0.0.1:$TOOL_PORT/healthz"

"$DEMO_DIR/client" \
	--idp-url "$DEX_ISSUER" \
	--user alice@example.com \
	--password password \
	--connector-id local \
	--omega-url "http://127.0.0.1:$SERVER_PORT" \
	--omega-issuer "$ISSUER" \
	--tool-url "http://127.0.0.1:$TOOL_PORT/tool/issues" \
	--agent "$AGENT" \
	| tee "$DEMO_DIR/client.out"

echo
echo "[demo] the same with ema-app, a registered client_id using private_key_jwt"
"$DEMO_DIR/client" \
	--idp-url "$DEX_ISSUER" \
	--user alice@example.com \
	--password password \
	--connector-id local \
	--client-id ema-app \
	--signing-key "$DEMO_DIR/ema-app.jwk" \
	--omega-url "http://127.0.0.1:$SERVER_PORT" \
	--omega-issuer "$ISSUER" \
	--tool-url "http://127.0.0.1:$TOOL_PORT/tool/issues" \
	--agent "$EMA_AGENT" \
	| tee "$DEMO_DIR/client-ema.out"

echo
echo "[demo] verifying the tool saw the chains rooted at alice"
check_chain() {
	for want in "\"delegation_chain\":[\"$ALICE\",\"$2\"]" "\"principal\":\"$ALICE\"" "\"caller_spiffe_id\":\"$2\""; do
		if ! grep -qF -- "$want" "$1"; then
			echo "FAIL: $1: tool response did not carry $want" >&2
			exit 1
		fi
	done
}
check_chain "$DEMO_DIR/client.out" "$AGENT"
check_chain "$DEMO_DIR/client-ema.out" "$EMA_AGENT"

echo "[demo] verifying the audit log"
audit=$(curl -fsS "http://127.0.0.1:$SERVER_PORT/v1/audit?since=0")
count() { printf '%s' "$audit" | jq --arg d "$1" '[.. | objects | select(.kind? == "token.id_jag" and .decision? == $d)] | length'; }
allow=$(count allow)
deny=$(count deny)
if [[ "$allow" -ne 2 || "$deny" -ne 4 ]]; then
	echo "FAIL: want 2 allow + 4 deny token.id_jag rows, got $allow allow + $deny deny" >&2
	echo "$audit" >&2
	exit 1
fi
verify=$(curl -fsS "http://127.0.0.1:$SERVER_PORT/v1/audit/verify")
if [[ "$(jq -r .valid <<<"$verify")" != "true" ]]; then
	echo "FAIL: audit chain verification failed: $verify" >&2
	exit 1
fi

echo
echo "[demo] success - Dex-issued ID-JAG redeemed for a delegated access token, misuse rejected and audited"
