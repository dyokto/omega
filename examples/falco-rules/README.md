# Falco rules for Omega

[`omega_rules.yaml`](omega_rules.yaml) is a [Falco](https://falco.org/) rules file that flags processes other than `omega` touching what an Omega deployment depends on: the agent's Workload API socket, the private keys it signs with, and its database. Falco watches system calls on the node, so it sees what Omega's audit log cannot: a process that never talks to Omega but reads its key or replaces its socket.

| Rule | Priority | Fires when | Threat model |
| --- | --- | --- | --- |
| Omega Workload API socket replaced | CRITICAL | A process other than `omega` unlinks, renames or links a file in the agent's socket directory (`/run/omega`, `/var/run/omega`) or the default `/tmp/omega-agent.sock` | S1 |
| Omega Workload API socket used from a shell tool | WARNING | A shell, `socat`, `nc`, `curl`, `grpcurl`, Python or Perl connects to `agent.sock` or `omega-agent.sock` | S1, S4 |
| Omega private key opened by another process | CRITICAL | A process other than `omega` opens a `.key` file under `/var/lib/omega/ca`, `/etc/omega/bundle-signing`, `/etc/omega/agent-tls` or `/etc/omega/tls`, renames or links a file into one's place, or removes one | I1 |
| Omega state written by another process | ERROR | A process other than `omega` opens the SQLite database (`omega.db*` under `/var/lib/omega`) or the decision spool for writing, or removes or renames over one of them | T1, T2, T4 |
| Unexpected process in an Omega container | ERROR | A program other than `/usr/local/bin/omega` starts in a container from `ghcr.io/dyokto/omega` | |

The threat model is [docs/threat-model.md](../../docs/threat-model.md). The paths are the Helm chart's defaults as the process sees them in its own mount namespace: `server.dataDir` `/var/lib/omega` (the disk CA is in `ca/` under it), `agent.socketPath` `/run/omega/agent.sock`, the bundle signing key, the agent's client certificate and the server's TLS key under `/etc/omega/`. The container rule and the Kubernetes fields in the output come from Falco's container plugin, which the file requires (Falco 0.41 or later loads it by default).

## Install

With the [Falco Helm chart](https://github.com/falcosecurity/charts/tree/master/charts/falco):

```bash
helm upgrade --install falco falcosecurity/falco -n falco --create-namespace \
  --set-file 'customRules.omega_rules\.yaml=omega_rules.yaml'
```

On a host, copy the file to `/etc/falco/rules.d/`.

## Adapt to your deployment

Every path, image and program the rules use is a list or macro at the top of the file. Change them in a local rules file loaded after this one rather than editing it, for example when the data directory is elsewhere or a backup agent reads the CA key:

```yaml
- list: omega_key_dirs
  items: [/srv/omega/ca]
  override:
    items: append

- list: omega_trusted_binaries
  items: [/usr/bin/restic]
  override:
    items: append
```

## What these rules do not see

- Paths are compared as the process sees them. A pod that mounts the socket directory or the data volume at another path, or a host process that reads the volume under `/var/lib/kubelet`, does not match. Stop the first with admission policy ([docs/admission.md](../../docs/admission.md)) and list the second's paths if you need them.
- With a non-disk `--ca-backend` the X.509 CA key is not on the node (threat model I1), so no rule here can see it used. The credential Omega reaches the upstream CA with is as sensitive; add its file to `omega_key_dirs` if it is a `.key` file, or write a rule for its path.
- The rules trust a process by its executable path (`omega_binaries`). A program run from `/usr/local/bin/omega`, or anything that can replace that file, is not reported. Keep the path read-only to everything but your package manager or image.
- The shell-tool rule matches the process name, which a process can choose: a renamed `socat` is not reported. Matching the executable path instead would miss the same tools installed under other names (the `alpine/socat` image runs `/usr/bin/socat1`), so treat it as a tripwire for hands-on use, not a control.
- Patterns in Omega's own decisions (a burst of denials, an identity that has never asked before) are in the audit log, not in system calls. Forward the audit log to a SIEM ([docs/observability.md](../../docs/observability.md)) and alert there.

## Run

```bash
make demo
```

The demo runs `falco --validate` on the file, then starts Falco 0.45.2 privileged with the modern eBPF probe and only these rules, does each action above in a throwaway container, and asserts that each rule fires. It then runs `omega server` and `omega agent` with the release image's binary path, which create the CA key and database and replace a stale socket, and asserts that nothing fires for them. It needs Docker, Go, and a kernel with BTF (5.8 or later); CI runs it on every pull request.
