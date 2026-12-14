#!/usr/bin/env bash
# run-demo.sh: admission policy next to Omega's runtime decisions.
#
# Asserts:
#   * the Kyverno ValidatingPolicy admits a Certificate whose SPIFFE ID is
#     under its own namespace and refuses one that names another
#     namespace's workload (kyverno test, offline);
#   * the Gatekeeper constraint refuses csi.spiffe.io volumes outside the
#     allowed namespaces and hostPath mounts of the agent's socket
#     directory (gator verify, offline);
#   * Omega's AuthZEN PDP allows the payments workload to write the
#     ledger and denies a workload of another namespace.
#
# The two admission checks run the upstream CLIs from their release
# images, so they need Docker but no cluster.
set -euo pipefail

KYVERNO_CLI_IMAGE="${KYVERNO_CLI_IMAGE:-ghcr.io/kyverno/kyverno-cli:v1.20.0}"
GATOR_IMAGE="${GATOR_IMAGE:-openpolicyagent/gator:v3.24.0}"
DEMO_DIR="${DEMO_DIR:-/tmp/omega-admission-demo}"
SERVER_PORT="${SERVER_PORT:-18097}"
EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"

cleanup() {
	[[ -f "$DEMO_DIR/server.pid" ]] && kill "$(cat "$DEMO_DIR/server.pid")" 2>/dev/null || true
}
trap cleanup EXIT

echo "[demo] kyverno test (Certificate SPIFFE IDs bound to their namespace)"
docker run --rm -v "$EXAMPLE_DIR/kyverno:/policies:ro" "$KYVERNO_CLI_IMAGE" test /policies

echo "[demo] gator verify (who may reach the Workload API socket)"
docker run --rm -v "$EXAMPLE_DIR/gatekeeper:/policies:ro" -w /policies "$GATOR_IMAGE" verify -v ./...

echo "[demo] starting omega server on :$SERVER_PORT"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"
omega server --http-addr "127.0.0.1:$SERVER_PORT" --trust-domain omega.local \
	--data-dir "$DEMO_DIR/server" --policy-dir "$EXAMPLE_DIR/policies" >"$DEMO_DIR/server.log" 2>&1 &
echo $! >"$DEMO_DIR/server.pid"
CP="http://127.0.0.1:$SERVER_PORT"
for _ in $(seq 1 100); do
	curl -fsS -o /dev/null "$CP/healthz" 2>/dev/null && break
	sleep 0.1
done
curl -fsS -o /dev/null "$CP/healthz" || { echo "FAIL: server did not come up" >&2; cat "$DEMO_DIR/server.log" >&2; exit 1; }

# spiffe://omega.local/k8s/payments/... is in the domain k8s.payments.
for d in k8s k8s.payments; do
	curl -fsS -o /dev/null -X POST "$CP/v1/domains" -H 'Content-Type: application/json' -d "{\"name\":\"$d\"}"
done

decide() { # spiffe-id -> decision
	curl -fsS -X POST "$CP/access/v1/evaluation" -H 'Content-Type: application/json' \
		-d "{\"subject\":{\"type\":\"Spiffe\",\"id\":\"$1\"},\"action\":{\"name\":\"write\"},\"resource\":{\"type\":\"Ledger\",\"id\":\"main\"}}" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)["decision"])'
}

echo "[demo] AuthZEN evaluation (what an admitted identity may do)"
got="$(decide spiffe://omega.local/k8s/payments/ledger)"
[[ "$got" == True ]] || { echo "FAIL: payments/ledger write: got $got, want True" >&2; exit 1; }
echo "  k8s/payments/ledger write Ledger::main -> allow"
got="$(decide spiffe://omega.local/k8s/media/web)"
[[ "$got" == False ]] || { echo "FAIL: media/web write: got $got, want False" >&2; exit 1; }
echo "  k8s/media/web       write Ledger::main -> deny"

echo "[demo] PASS"
