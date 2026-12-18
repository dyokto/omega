# ADR 0032: Node agents obtain workload SVIDs within a configured scope

## Status

Accepted.

## Context

The node agent attests a workload (by UID with `--map`, or by pod with the Kubernetes workload attestor, ADR 0020) and then asks the server for that workload's SVID through `POST /v1/svid` and `POST /v1/svid/jwt`. Under `--require-auth` the server lets a caller obtain only its own identity, so the agent's requests for anyone else are refused. Every deployment that uses the agent for workloads, including the Linkerd and Istio integrations in `dyokto/omega-integrations`, has had to run the server without `--require-auth`, where anyone who can reach the listener can mint any identity (S3 in the threat model).

SPIRE scopes an agent with registration entries: each entry names a parent ID, usually the agent's node ID or a node alias, and the server signs a workload SVID for an agent only when an entry for that SPIFFE ID has the agent as parent. A compromised agent can obtain the identities registered below it and nothing else.

ADR 0020 decided against a registration-entry store and selector matching on the server: the agent decides the SPIFFE ID and the server issues it. The question here is how the server decides which IDs a given agent may ask for, without that store.

## Decision

1. **The agent authenticates with its own SVID.** It already presents `--client-cert` and `--client-key` to the control plane, however that SVID was obtained (issued by hand, or enrolled through an attestor). The agent refuses to hand that identity to a workload: the server lets any caller renew its own ID, so a workload mapped or attested to the agent's ID would otherwise receive the agent's SVID and its scope. A `--map` entry naming it stops the agent at start, and an attested workload that resolves to it is refused with `PermissionDenied`.
2. **The server binds agents to ID ranges with `--agent-scope`.** `--agent-scope 'agent=<pattern>,ids=<pattern>'` is repeatable. Each pattern is a SPIFFE ID or a prefix ending in `/`, which matches every ID below it on a path-segment boundary (`spiffe://td/k8s/` does not match `spiffe://td/k8s-x/a`). A caller matched by `agent` may obtain any identity matched by `ids`, through both issuance routes. This plays the role of SPIRE's parent ID: a scope per node (`agent=spiffe://td/nodes/n1,ids=spiffe://td/vm/n1/`) bounds each node to its own workloads, and a scope per node group (`agent=spiffe://td/nodes/,ids=spiffe://td/k8s/`) matches the Kubernetes case, where any node may run any pod. The scope is static configuration rather than stored entries, so there is no new table, API or replication path.
3. **Some identities are never issued to an agent.** An identity matched by any scope's `agent` pattern (so an agent cannot become another agent and inherit its scope), a `--domain-root-admin`, a `--ui-proxy`, a `--decision-recorder`, and any principal that administers a domain are refused whatever the scope says. A request outside the agent's scope is refused as such before these checks, so a refusal does not say which IDs outside the scope hold authority. Inside the scope, all of them are checked on every request, and domain admins once more after the SVID is signed and before it is returned, so a grant that commits while the SVID is being signed still withholds it. All but domain admins are also checked at start, where an overlapping configuration is refused, and an `agent` pattern may not cover a root admin or a `--ui-proxy`. A pattern must name a path below the trust domain (neither `spiffe://td/` nor `spiffe://td` itself), and both `agent` and `ids` must be in the server's trust domain, so a `--client-ca` that also trusts a federated root does not let that domain's nodes act as agents here. `--agent-scope` needs `--require-auth` and is refused in `spire-upstream` mode, which issues nothing. It exists only on the combined `omega server`, like `--ui-proxy` (ADR 0028): `omega server identity` has no root admins, recorders or domain tree to check against.
4. **Only a root admin makes an ID in a scope a domain admin.** Domain admins change at run time, so the request-time check above is what keeps them from an agent. Without more, any domain admin could take a workload's SVID away from its agent by granting that workload's ID admin on a domain of its own. So `POST /v1/domains` and `POST /v1/domains/{name}/admins` refuse (`403`, audited and rate-limited like an issuance refusal) to make an ID that some `ids` pattern covers a domain admin unless the caller is a `--domain-root-admin`. Grants made before a scope was configured, or written behind the API, are still caught when the agent asks.
5. **Self-renewal and every other caller are unchanged.** A caller may still renew its own identity. A caller that matches no scope is refused as before.
6. **Issuance is audited with the agent as actor.** `svid.issue.x509` and `svid.issue.jwt` rows now carry the authenticated caller as `actor`; a scoped issuance also records the `agent_scope` that allowed it, and its SVID is returned only once that row is written (`500` and no SVID otherwise), so every identity an agent obtained is in the chain. Self-renewal keeps the best-effort row it had. A refusal is written as a `deny` row of the same kind, so readers of the chain count issued SVIDs by `decision == "ok"` (the UI does), with the caller as actor, the requested ID as subject and a reason (`not-agent`, `out-of-scope`, `agent-identity`, `privileged`, or `error` when the domain-admin lookup failed), at most once a minute per caller, reason and route, with a count of the refusals in between, as `--ui-proxy` refusals are (ADR 0023). `agent-identity` and `privileged` refusals are limited per requested ID instead, so every identity with authority an agent asked for is in the chain. `omega_svid_issue_refused_total{reason}` counts them all. The agent answers a refused workload with `PermissionDenied` instead of `Internal`.

## Consequences

Easier:

- The agent, with either attestor, works against a server that runs with `--require-auth`, so a deployment that uses it no longer needs an open CA.
- A compromised agent is bounded by its scope, and a caller that is not an agent obtains nothing but its own identity.

Harder:

- The server does not know which workloads exist. Within its scope a compromised agent can obtain any ID, including ones no workload holds, as a SPIRE agent can obtain any entry parented to it. Narrow scopes, and a per-node scope where the workloads are per node, keep that small.
- With the Kubernetes attestor the useful scope is usually cluster-wide, since pods move between nodes: every node can obtain every pod identity under the template's prefix. SPIRE has the same property for entries parented to a cluster-wide node alias.
- A domain admin is refused by a database lookup on each scoped request (indexed on the principal), so a control plane that cannot read its database answers `500` rather than issuing. A workload that a root admin makes a domain admin stops being issued through the agent and has to enrol another way. The check runs at issuance, last just before the SVID is returned, so an SVID returned before the grant committed stays valid until it expires (ADR 0003: no revocation, short lifetimes).
- Refusals are rate-limited, successful issuance is not: an agent can request SVIDs in its scope as fast as the server signs them, and each one is a row in the chain, as self-renewal already was.
- The scope is configuration: changing it means restarting the server, and every replica must carry the same flags.
- Workloads that share an ID share one SVID on the node, as ADR 0020 already notes.

## Scope fit

Rule 2 in [design-philosophy.md](../design-philosophy.md): *"Is it a control-plane decision Omega owns?"*

Yes. Which caller may be issued which identity is the issuance decision of the control plane Omega runs; the attestors that tell the agent who a workload is stay on the agent, where ADR 0020 put them.
