# Server roles

`omega server` runs the whole control plane in one process. It can also run as two separate servers: `omega server identity` issues SVIDs and serves trust bundles, and `omega server policy` keeps domains, groups and policies and answers AuthZEN requests. The design decision is [ADR 0028](adr/0028-identity-and-policy-server-roles.md).

```mermaid
flowchart LR
  subgraph combined [omega server]
    I1[identity] --- P1[policy]
  end
  subgraph split [split control plane]
    I2[omega server identity] ~~~ P2[omega server policy]
  end
  A[omega agent] -- SVIDs, bundles --> I2
  A -- policy bundle, decisions --> P2
  PEP -- AuthZEN --> P2
```

## Which one to run

| You want | Run |
| --- | --- |
| Everything, one process | `omega server` (the default, unchanged) |
| SVIDs, JWT-SVIDs, trust bundles, federation, token exchange, without a PDP or admin API | `omega server identity` |
| Domains, groups, SCIM, stored policies and an AuthZEN PDP, without a CA | `omega server policy` |
| Authorization over SVIDs that SPIRE or Istio issues | `omega server policy` with `--trust-domain` and `--client-ca` set to the upstream's, or `omega server --identity-source=spire-upstream` when you also want Omega to serve that bundle |

## What each role serves

| Role | Routes |
| --- | --- |
| both | `/healthz`, `/v1/leader`, `/metrics`, `GET /v1/audit`, `GET /v1/audit/verify` |
| identity | `/v1/svid`, `/v1/svid/jwt`, `/v1/attest/k8s`, `/v1/attest/join-token`, `/v1/join-tokens`, `/v1/oidc/exchange`, `/v1/token/exchange`, `/oauth2/token`, `/v1/bundle`, `/v1/spiffe-bundle`, `/v1/jwt/bundle`, `/v1/federation/bundles`, `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` |
| policy | `/v1/domains/...`, `/scim/v2/...`, `/access/v1/...`, `/v1/policies/...`, `/v1/policy/bundle`, `/v1/audit/decisions`, `/.well-known/authzen-configuration` |

A route of the other role answers `404`. Each role accepts only its own flags, so `omega server policy --ca-backend=vault-pki` fails at startup instead of being ignored; `omega server identity --help` and `omega server policy --help` list them. `--domain-root-admin` is on both: it administers domains on the policy role and creates [join tokens](join-token.md) on the identity role.

## Run them apart

Each role needs its own `--data-dir` or `--db`. Each keeps its own audit chain, which has one writer, and on a shared Postgres the two would take turns holding the same leader lock.

```bash
omega server identity --data-dir /var/lib/omega-identity --http-addr 0.0.0.0:8080 \
  --tls-cert tls.crt --tls-key tls.key --client-ca bundle.pem --require-auth

omega server policy --data-dir /var/lib/omega-policy --http-addr 0.0.0.0:8081 \
  --tls-cert tls.crt --tls-key tls.key --client-ca bundle.pem --require-auth \
  --policy-dir /etc/omega/policies --issuer-url https://pdp.example.com
```

`bundle.pem` is the identity role's trust bundle (`GET /v1/bundle`), so both servers accept the same SVIDs. The policy role has no CA: it never writes a key to its data directory, and `--issuer-url` there only sets the URL that `/.well-known/authzen-configuration` names the PDP under.

Node agents take SVIDs from the identity role and point the local PDP at the policy role:

```bash
omega agent --server https://omega-identity:8080 --policy-server https://omega-policy:8081 \
  --server-ca ca.pem --client-cert svid.pem --client-key svid.key \
  --map uid=1000,id=spiffe://omega.local/example/web \
  --local-pdp-addr 127.0.0.1:8181 --policy-bundle-key bundle.pub
```

## Limits of a split control plane

- **Two audit chains.** Issuance events are on the identity role's chain; domain, group and policy changes and decisions are on the policy role's. Forward both to your SIEM.
- **Token exchange and the ID-JAG grant are decided on the identity role**, from its own `--policy-dir`. That role has no domain tree or groups, so these policies must name SPIFFE IDs. The identity role refuses to start, or to reload on `SIGHUP`, with a policy that names a `Domain::` or `Group::` entity, since such a rule would match nothing and a `forbid` on a domain would be skipped.
- **The policy role has no trust bundle to follow**, so it trusts exactly its `--client-ca` file. After the identity role's CA rotates, or a CA is dropped after a compromise, update the policy role's `--client-ca` file and send it `SIGHUP` (after a compromise, restart it to close open connections). Until then it trusts the old CA and refuses SVIDs from the new one.
- **`--ui-proxy` needs both roles in one process**: the UI signs a person in through the identity role and acts for them on the policy API. Run the combined server for the web UI's policy editing.
- **`--agent-scope` needs both roles in one process** ([ADR 0032](adr/0032-agent-scoped-workload-issuance.md)): issuance is on the identity role, but an agent must never obtain a root admin's, decision recorder's or domain admin's identity, and those live on the policy role. Node agents that obtain workload SVIDs under `--require-auth` need the combined server.

## Helm

The chart's `server.role` selects the role of the release's server (empty runs both). A split control plane is two releases, one with `server.role=identity` and one with `server.role=policy`; the chart refuses values that belong to the other role, such as `server.scimProviders` with `server.role=identity`. `agent.localPDP.policyServerURL` sets the agent's `--policy-server`; with `verifyBundle` on, also set `agent.localPDP.bundleKeyFromPolicyRelease=true` once `tlsSecret` holds the policy release's `bundle.pub`. See [charts/omega](../charts/omega/README.md).
