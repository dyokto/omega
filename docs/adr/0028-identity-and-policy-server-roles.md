# ADR 0028: Identity and policy server roles that run apart

## Status

Accepted. Refines [ADR 0004](0004-single-binary-three-roles.md): the binary stays one, and `omega server` stays the default.

## Context

`omega server` does two jobs. It is an issuer, like a SPIRE server: it signs X.509-SVIDs and JWT-SVIDs, serves the trust bundles, federates them and mints delegated tokens. And it is a policy service, like OPA with a management API: it keeps the domain tree, groups, SCIM-provisioned people and stored policies, and answers AuthZEN requests. Until now an operator who wanted one job got both, with the CA, its key and its backend flags in a process whose only work was to decide.

That is the "use all of it or none" shape the project set out to avoid. A team that already runs SPIRE gets close today with `--identity-source=spire-upstream`, but it still starts a server that carries issuance code paths, serves a trust bundle and accepts CA flags. A team that wants only issuance has no way to leave out the PDP and its admin surface. ADR 0004 kept the roles in one binary for one install and one image, and expected a later ADR if the bundled server proved too coarse.

The handlers already separate cleanly. Everything that issues or serves trust material uses the identity source; everything that decides or manages policy uses the store, the policy engine and the domain directory. The two meet only where issuance asks Cedar for permission (`token.exchange`, `token.id_jag`) and where a UI proxy signs a person in on one side and acts for them on the other.

## Decision

Add two subcommands under `omega server`. Each runs one role; `omega server` with no subcommand runs both, as before, with the same flags and routes.

| | `omega server identity` | `omega server policy` |
| --- | --- | --- |
| Routes | `POST /v1/svid`, `POST /v1/svid/jwt`, `POST /v1/attest/k8s`, `POST /v1/attest/join-token`, `POST /v1/join-tokens`, `POST /v1/oidc/exchange`, `POST /v1/token/exchange`, `POST /oauth2/token`, `GET /v1/bundle`, `GET /v1/spiffe-bundle`, `GET /v1/jwt/bundle`, `GET /v1/federation/bundles`, `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` | `/v1/domains/...` (with groups), `/scim/v2/...`, `/access/v1/...`, `/v1/policies/...`, `GET /v1/policy/bundle`, `POST /v1/audit/decisions`, `/.well-known/authzen-configuration` |
| Flags of its own | `--identity-source*`, `--ca-*`, `--upstream-ca-*`, `--federate-with`, `--federation-allow-insecure`, `--spiffe-bundle-refresh-hint`, `--oidc-idp`, `--id-jag-*`, `--k8s-*`, `--kubeconfig`, `--token-exchange-audience`, `--enforce-token-exchange-policy`, `--join-token-id-prefix` | `--scim-idp`, `--decision-recorder`, `--policy-bundle-signing-key`, `--authzen-search-entity-store` |

Both serve `/healthz`, `/v1/leader`, `/metrics` and the audit reads, and take the storage, listener, TLS, `--require-auth`, `--domain-root-admin` (domain administration on the policy role, join token creation on the identity role, ADR 0027), `--policy-dir`, tracing and audit forwarding flags. A flag of the other role is an unknown flag, so a misplaced setting fails at startup instead of being ignored. A route of the other role is not registered and answers `404`.

1. **The policy role has no identity source.** It creates no CA, reads no upstream bundle, and holds no signing key. It knows its trust domain, which places a SPIFFE ID in a domain (ADR 0014), and nothing else. Callers authenticate over mTLS against `--client-ca`, which is the identity role's bundle (or an upstream SPIRE bundle), exactly as on the combined server. `--issuer-url` on this role is the public URL that AuthZEN discovery names the PDP under.
2. **Each role has its own store and audit chain.** They do not share a database. The audit chain has one writer (ADR 0002), and two roles on one Postgres would contend for the same advisory lock, so one of them would refuse every write. Each role's `GET /v1/audit/verify` covers its own chain: issuance events on one, policy changes and decisions on the other.
3. **The identity role still asks Cedar about its own grants.** Token exchange and the ID-JAG grant are issuance decisions, so they stay in the identity role and evaluate the policies in its `--policy-dir`. That role has no domain tree and no groups, so a rule naming a `Domain::` or `Group::` entity would match nothing, and a `forbid` on a domain would be skipped. The identity role refuses to load such a policy set, at startup and on `SIGHUP`, and names the files.
4. **The UI proxy needs both roles.** `--ui-proxy` signs a person in through `POST /v1/oidc/exchange` and verifies that person's JWT-SVID on the policy API, so its flags exist only on the combined server.
5. **Node agents can follow a split control plane.** `omega agent --policy-server URL` points the local PDP at the policy role for bundles and decision records, while `--server` keeps pointing at the identity role for SVIDs. The same `--server-ca` and client certificate apply to both.

### Alternatives considered

- **Filter routes but share one store.** Rejected: both roles append to the audit chain, which has a single writer, and the leader lock would leave one role unable to write.
- **Run the policy role as `--identity-source=spire-upstream` against the identity role's bundle.** Rejected: the policy role has no use for a trust bundle of its own beyond `--client-ca`, and the upstream mode still serves bundles and answers issuance routes with `501`.
- **Separate binaries.** Out of scope for this decision; ADR 0004 still holds.
- **A third `federation` role.** Federation exchanges trust bundles, which only the identity role holds, so it stays there.

## Consequences

Easier:

- A team that only needs SVIDs runs a server with no PDP or admin surface, and a team that only needs decisions runs one with no CA, key or backend credentials.
- Each role scales and restarts on its own. Decisions keep working while the issuer is down for a CA rotation, and the reverse.
- Combined deployments, the chart's default, the examples and the quickstart are unchanged.

Harder:

- A split deployment runs two servers, two stores and two audit chains. A SIEM that wants one view reads both forwarders.
- Policies that gate token exchange or the ID-JAG grant on a split identity role cannot use domains or groups; the role refuses them, so a policy set moved from the combined server may need rewriting against SPIFFE IDs.
- The policy role trusts callers through `--client-ca`, read once at startup as on the combined server. When the identity role's CA rotates, or a CA is dropped after a compromise, the file has to be updated and the policy role restarted.
- `--ui-proxy` is not available in a split deployment.

New obligations:

- A new route is registered under the role whose state it touches, or under both if it only reads the process's own audit chain or health.
- A new server flag is registered on the role that reads it. `TestServerRoleFlagsPartitionTheCombinedSet` checks that the combined server's flags stay the union of the two roles plus the UI proxy flags.

## Scope fit

Rule 2 in [design-philosophy.md](../design-philosophy.md): *"Is it a control-plane decision Omega owns?"*

Yes. Issuing an SVID and deciding an AuthZEN request are the two decisions the control plane exists to make. This changes where each one can run, not what Omega does, and adds no new wire format or surface.
