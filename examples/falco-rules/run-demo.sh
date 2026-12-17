#!/usr/bin/env bash
# run-demo.sh: Omega's Falco rules, validated and then fired for real.
#
# Asserts:
#   * falco --validate accepts omega_rules.yaml;
#   * with Falco watching the host (modern eBPF), each rule fires on the
#     action it is written for, done in a throwaway container: replacing
#     the agent's socket, dialing it with socat, opening a CA key, writing
#     the database, and running a program in a container from an Omega
#     image.
#
# Needs Docker and a kernel Falco's modern eBPF probe supports (5.8+ with
# BTF, as on GitHub's ubuntu runners). The Falco container is privileged.
set -euo pipefail

FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.25}"
SOCAT_IMAGE="${SOCAT_IMAGE:-alpine/socat:1.8.1.3}"
NAME="${NAME:-omega-falco-demo}"
# Stands in for the Omega image: the rule matches on the repository name.
FAKE_OMEGA_IMAGE="ghcr.io/dyokto/omega:falco-demo"
EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$EXAMPLE_DIR/../.." && pwd)"
WORK="$(mktemp -d)"

cleanup() {
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	docker rmi "$FAKE_OMEGA_IMAGE" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

echo "[demo] falco --validate"
docker run --rm -v "$EXAMPLE_DIR:/rules:ro" "$FALCO_IMAGE" falco --validate /rules/omega_rules.yaml

echo "[demo] starting Falco with only the Omega rules"
docker run -d --name "$NAME" --privileged \
	-v /sys/kernel/tracing:/sys/kernel/tracing:ro \
	-v /var/run/docker.sock:/host/var/run/docker.sock \
	-v /proc:/host/proc:ro \
	-v /etc:/host/etc:ro \
	-v "$EXAMPLE_DIR:/rules:ro" \
	"$FALCO_IMAGE" falco -r /rules/omega_rules.yaml -o json_output=true >/dev/null

docker pull -q "$ALPINE_IMAGE" >/dev/null
docker pull -q "$SOCAT_IMAGE" >/dev/null
# A label gives it its own image ID: a plain `docker tag` shares alpine's,
# and the container plugin may then report the image as alpine.
printf 'FROM %s\nLABEL org.opencontainers.image.title=omega-falco-demo\n' "$ALPINE_IMAGE" |
	docker build -q -t "$FAKE_OMEGA_IMAGE" - >/dev/null

# fired RULE [EVT]: RULE has fired, on an event whose type starts with EVT
# if given (output_fields, which holds evt.type, comes before rule).
fired() { grep -q "\"evt.type\":\"${2:-}.*\"rule\":\"$1\"" < <(docker logs "$NAME" 2>&1); }

# expect RULE ACTION...: repeat ACTION until RULE fires. Repeating covers
# Falco still starting and the container plugin still looking up a new
# container's image.
# With EVT=... set, expect also requires the alert to be for that event type.
expect() {
	local rule="$1"
	shift
	for _ in $(seq 1 30); do
		"$@" >/dev/null 2>&1 || true
		sleep 2
		if fired "$rule" "${EVT:-}"; then
			echo "  fired: $rule${EVT:+ ($EVT)}"
			return 0
		fi
	done
	echo "FAIL: '$rule' did not fire" >&2
	docker logs "$NAME" 2>&1 | tail -40 >&2
	exit 1
}

echo "[demo] triggering each rule"
expect "Omega state written by another process" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /var/lib/omega && echo x > /var/lib/omega/omega.db'
EVT="unlink" expect "Omega state written by another process" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /var/lib/omega && touch /var/lib/omega/omega.db && rm /var/lib/omega/omega.db'
expect "Omega private key opened by another process" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /var/lib/omega/ca && echo k > /var/lib/omega/ca/ca.key && cat /var/lib/omega/ca/ca.key'
EVT="rename" expect "Omega private key opened by another process" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /var/lib/omega/ca && echo k > /var/lib/omega/new && mv /var/lib/omega/new /var/lib/omega/ca/ca.key'
EVT="unlink" expect "Omega private key opened by another process" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /var/lib/omega/ca && touch /var/lib/omega/ca/ca.key && rm /var/lib/omega/ca/ca.key'
expect "Omega Workload API socket replaced" \
	docker run --rm "$ALPINE_IMAGE" sh -c 'mkdir -p /run/omega && touch /run/omega/agent.sock && rm /run/omega/agent.sock'
expect "Omega Workload API socket used from a shell tool" \
	docker run --rm --entrypoint sh "$SOCAT_IMAGE" -c \
	'mkdir -p /run/omega && (socat UNIX-LISTEN:/run/omega/agent.sock - >/dev/null &) && sleep 1 && socat -u /dev/null UNIX-CONNECT:/run/omega/agent.sock'
expect "Unexpected process in an Omega container" \
	docker run --rm "$FAKE_OMEGA_IMAGE" sh -c 'sleep 3; ls /'

echo "[demo] omega itself trips none of them"
# The server creates its CA key and database, and the agent removes the
# stale socket before it binds, all as /usr/local/bin/omega.
CGO_ENABLED=0 go -C "$REPO_ROOT" build -o "$WORK/omega" ./cmd/omega
alerts() { grep -c '"rule":"' < <(docker logs "$NAME" 2>&1) || true; }
# Let alerts from the last expect's repeated actions arrive first.
sleep 5
before="$(alerts)"
docker run --rm -v "$WORK/omega:/usr/local/bin/omega:ro" "$ALPINE_IMAGE" sh -c '
	omega server --http-addr 127.0.0.1:8080 --data-dir /var/lib/omega >/dev/null 2>&1 &
	mkdir -p /run/omega && touch /run/omega/agent.sock
	sleep 2
	omega agent --socket /run/omega/agent.sock --server http://127.0.0.1:8080 --map uid=0,id=spiffe://omega.local/demo/root >/dev/null 2>&1 &
	sleep 3
	test -S /run/omega/agent.sock'
sleep 5
# Nothing in that container may raise an alert, omega or anything it starts.
after="$(alerts)"
if [[ "$after" != "$before" ]]; then
	echo "FAIL: $((after - before)) alert(s) while omega ran" >&2
	docker logs "$NAME" 2>&1 | grep '"rule":"' | tail -n "$((after - before))" >&2
	exit 1
fi
echo "  no alerts while omega ran"

echo "[demo] PASS"
