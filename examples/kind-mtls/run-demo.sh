#!/usr/bin/env bash
# run-demo.sh: the chart serves HTTPS and authenticates callers by their
# client certificate.
#
#   1. issues a demo CA, the server's certificate and an admin's client
#      certificate (spiffe://omega.local/platform/admin);
#   2. installs the chart with server.tls, server.tls.clientCA,
#      server.requireAuth and server.clientCertOptional, so the probes
#      use HTTPS, and checks: /healthz answers without a certificate, a
#      domain write is refused without one and accepted with the admin's,
#      and a certificate from another CA is refused;
#   3. upgrades with clientCertOptional=false, so the probes fall back to
#      TCP, and checks that the handshake now refuses a caller without a
#      certificate and accepts the admin;
#   4. installs cert-manager, lets a CA Issuer sign the serving
#      certificate through server.tls.certManager, and checks the server
#      presents it.
set -euo pipefail

CLUSTER="${CLUSTER:-omega-mtls}"
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-v1.19.3}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
PORT="${PORT:-18450}"
ADMIN=spiffe://omega.local/platform/admin
PF_PID=""

cleanup() {
	[[ -n "$PF_PID" ]] && kill "$PF_PID" 2>/dev/null || true
	rm -rf "$WORK"
	[[ "${KEEP:-}" == 1 ]] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
	echo "[demo] FAIL: $1" >&2
	kubectl get pods -o wide >&2 || true
	kubectl describe statefulset/omega-server | tail -20 >&2 || true
	kubectl logs statefulset/omega-server --tail=30 >&2 || true
	exit 1
}

# issue NAME CA SAN: a leaf signed by the CA in $WORK/CA.{crt,key}.
issue() {
	{
		echo "basicConstraints=CA:FALSE"
		echo "keyUsage=digitalSignature"
		echo "extendedKeyUsage=serverAuth,clientAuth"
		echo "subjectAltName=$3"
	} >"$WORK/$1.ext"
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
		-keyout "$WORK/$1.key" -out "$WORK/$1.csr" 2>/dev/null
	openssl x509 -req -in "$WORK/$1.csr" -CA "$WORK/$2.crt" -CAkey "$WORK/$2.key" \
		-CAcreateserial -days 1 -extfile "$WORK/$1.ext" -out "$WORK/$1.crt" 2>/dev/null
}
newca() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -days 1 \
		-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
		-keyout "$WORK/$1.key" -out "$WORK/$1.crt" 2>/dev/null
}

port_forward() {
	[[ -n "$PF_PID" ]] && kill "$PF_PID" 2>/dev/null || true
	kubectl port-forward svc/omega-server "$PORT:8080" >"$WORK/pf.log" 2>&1 &
	PF_PID=$!
	for _ in $(seq 1 50); do
		nc -z 127.0.0.1 "$PORT" 2>/dev/null && return 0
		sleep 0.2
	done
	fail "port-forward did not come up"
}

# code [CURL-ARGS...]: the HTTP status, or "tls" when the handshake fails.
code() {
	local c
	c="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/demo-ca.crt" --resolve "omega-server:$PORT:127.0.0.1" "$@")" || {
		echo tls
		return
	}
	echo "$c"
}
admin=(--cert "$WORK/admin.crt" --key "$WORK/admin.key")
SU="https://omega-server:$PORT"
domain_body='{"name":"payments"}'

# want WHAT GOT WANT
want() { [[ "$2" == "$3" ]] || fail "$1: got $2, want $3"; echo "  ok: $1 -> $2"; }

echo "[demo] creating kind cluster $CLUSTER"
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER" --wait 120s >/dev/null

echo "[demo] building and loading the omega image"
docker build -q -t omega:mtls-demo "$REPO_ROOT" >/dev/null
kind load docker-image omega:mtls-demo --name "$CLUSTER" >/dev/null

echo "[demo] issuing the demo CA, the server certificate and the admin's client certificate"
newca demo-ca
newca other-ca
issue server demo-ca "DNS:omega-server,DNS:omega-server.default.svc,DNS:omega-server.default.svc.cluster.local"
issue admin demo-ca "URI:$ADMIN"
issue stranger other-ca "URI:$ADMIN"
kubectl create secret tls omega-manual-tls --cert="$WORK/server.crt" --key="$WORK/server.key" >/dev/null
kubectl create secret generic omega-client-ca --from-file=ca.crt="$WORK/demo-ca.crt" >/dev/null

common=(
	--set image.repository=omega --set image.tag=mtls-demo --set image.pullPolicy=Never
	--set server.persistence.enabled=false --set agent.enabled=false
	--set server.tls.enabled=true
	--set server.tls.clientCA.secretName=omega-client-ca
	--set server.requireAuth=true
	--set "server.domainRootAdmins[0]=$ADMIN"
)

echo "[demo] installing the chart: TLS, client CA, require-auth, client certificate optional"
helm install omega "$REPO_ROOT/charts/omega" --wait --timeout 5m "${common[@]}" \
	--set server.tls.secretName=omega-manual-tls --set server.clientCertOptional=true >/dev/null ||
	fail "helm install (the HTTPS readiness probe did not pass)"
[[ "$(kubectl get statefulset omega-server -o jsonpath='{.spec.template.spec.containers[0].readinessProbe.httpGet.scheme}')" == HTTPS ]] ||
	fail "readiness probe is not HTTPS"
port_forward
want "GET /healthz without a certificate" "$(code "$SU/healthz")" 200
want "POST /v1/domains without a certificate" "$(code -X POST -H 'Content-Type: application/json' -d "$domain_body" "$SU/v1/domains")" 401
want "POST /v1/domains as the admin" "$(code "${admin[@]}" -X POST -H 'Content-Type: application/json' -d "$domain_body" "$SU/v1/domains")" 201
want "GET /healthz with a certificate from another CA" "$(code --cert "$WORK/stranger.crt" --key "$WORK/stranger.key" "$SU/healthz")" tls

echo "[demo] upgrading: client certificate required in the handshake"
helm upgrade omega "$REPO_ROOT/charts/omega" --wait --timeout 5m "${common[@]}" \
	--set server.tls.secretName=omega-manual-tls --set server.clientCertOptional=false >/dev/null ||
	fail "helm upgrade (the TCP readiness probe did not pass)"
kubectl rollout status statefulset/omega-server --timeout=180s >/dev/null
[[ -n "$(kubectl get statefulset omega-server -o jsonpath='{.spec.template.spec.containers[0].readinessProbe.tcpSocket.port}')" ]] ||
	fail "readiness probe is not a TCP check"
port_forward
want "GET /healthz without a certificate" "$(code "$SU/healthz")" tls
# kubectl port-forward exits when the pod side resets a connection, which
# a refused handshake does, so start it again.
port_forward
want "GET /healthz as the admin" "$(code "${admin[@]}" "$SU/healthz")" 200
# Persistence is off, so the upgrade's new pod starts with an empty store.
want "POST /v1/domains as the admin" "$(code "${admin[@]}" -X POST -H 'Content-Type: application/json' -d "$domain_body" "$SU/v1/domains")" 201

echo "[demo] installing cert-manager $CERT_MANAGER_VERSION"
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml" >/dev/null
kubectl -n cert-manager rollout status deploy/cert-manager-webhook --timeout=180s >/dev/null
kubectl create secret tls cm-demo-ca --cert="$WORK/demo-ca.crt" --key="$WORK/demo-ca.key" >/dev/null
for _ in $(seq 1 30); do
	kubectl apply -f - >/dev/null 2>&1 <<YAML && break
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: demo-ca
spec:
  ca:
    secretName: cm-demo-ca
YAML
	sleep 2
done
kubectl wait issuer/demo-ca --for=condition=Ready --timeout=60s >/dev/null

echo "[demo] upgrading: serving certificate from server.tls.certManager"
helm upgrade omega "$REPO_ROOT/charts/omega" --wait --timeout 5m "${common[@]}" \
	--set server.tls.certManager.enabled=true --set server.tls.certManager.issuerRef.name=demo-ca \
	--set server.clientCertOptional=true >/dev/null ||
	fail "helm upgrade with server.tls.certManager"
kubectl wait certificate/omega-server --for=condition=Ready --timeout=120s >/dev/null
kubectl rollout status statefulset/omega-server --timeout=180s >/dev/null
port_forward
want "GET /healthz without a certificate" "$(code "$SU/healthz")" 200
served="$(openssl s_client -connect "127.0.0.1:$PORT" -servername omega-server </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256)"
issued="$(kubectl get secret omega-server-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -fingerprint -sha256)"
want "served certificate is the cert-manager one" "$served" "$issued"
[[ "$(kubectl get secret omega-server-tls -o jsonpath='{.metadata.annotations.cert-manager\.io/certificate-name}')" == omega-server ]] ||
	fail "omega-server-tls was not written by cert-manager"

echo "[demo] success"
