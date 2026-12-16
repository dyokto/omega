# Helm chart with HTTPS and client-certificate authentication

The chart serves HTTPS with `server.tls` and authenticates callers by their client certificate with `server.tls.clientCA` and `server.requireAuth`:

```yaml
server:
  tls:
    enabled: true
    secretName: omega-server-tls     # kubernetes.io/tls Secret, or certManager.enabled
    clientCA:
      secretName: omega-client-ca    # key ca.crt
  requireAuth: true
  clientCertOptional: true           # health, bundles and discovery without a certificate
  domainRootAdmins:
    - spiffe://omega.local/platform/admin
agent:
  enabled: false
```

With `clientCertOptional` the probes call `/healthz` over HTTPS. Without it every handshake needs a client certificate, which a kubelet probe cannot send, so the probes check the TCP port instead.

## Run

```bash
make demo
```

It creates a kind cluster, loads a locally built image, and installs the chart three ways:

1. A serving certificate from a Secret, `requireAuth` and `clientCertOptional`. `/healthz` answers without a client certificate, `POST /v1/domains` is refused with 401 without one and accepted with the admin's, and a certificate from another CA fails the handshake.
2. The same with `clientCertOptional=false`. A caller without a certificate fails the handshake; the admin reaches `/healthz` and can create a domain.
3. The serving certificate from a cert-manager `Certificate` (`server.tls.certManager`) signed by a CA `Issuer`, and checks the server presents it.

It needs Docker, kind, kubectl, helm, curl and openssl; `make down` removes the cluster (the script also removes it on exit unless `KEEP=1`).

## What to know

- Omega reads its certificate and the client CA at startup. When cert-manager renews the certificate, restart the server (`kubectl rollout restart statefulset/omega-server`) or use a controller that restarts pods when a Secret changes.
- Under `--require-auth` the server issues an SVID only for the caller's own SPIFFE ID, so the node agent cannot issue SVIDs for workloads. The chart therefore refuses `server.tls.enabled` with the agent unless `agent.localPDP` is on (it carries the CA the agent needs), and refuses `agent.k8sWorkloadAttestor` with `server.requireAuth`.
