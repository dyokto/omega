# ADR 0026: ID-JAGs without a `resource` claim use the IdP's configured resources

## Status

Accepted. Amends decision 5 of [ADR 0011](0011-id-jag-authorization-grant.md).

## Context

ADR 0011 refuses an ID-JAG with no `resource` claim, so the issued token's audience always comes from the IdP. Draft -06 of the ID-JAG spec makes the claim optional and says what the authorization server does without it (§5.2): it MAY pick default resources from policy or client configuration, or it MAY require the claim and then MUST answer `invalid_grant`.

Keycloak's ID-JAG issuer ([keycloak/keycloak#49998](https://github.com/keycloak/keycloak/pull/49998), not merged as of 2026-12) refuses the `resource` parameter and never puts the claim in. Run against a Keycloak nightly with that change, every ID-JAG it issued for Omega came back `invalid_target`, so Omega could not be used with it at all. Dex sets the claim from the client's `resource` parameter and works unchanged.

## Decision

1. `--id-jag-idp` takes an optional, repeatable `resource=<uri>` key: the resources an ID-JAG from that IdP grants when it has no `resource` claim. Each value must be an absolute URI without a fragment (RFC 8707 §2).
2. When the claim is present, it alone decides, and the `resource=` list is ignored. A present claim that is not a non-empty string or a non-empty array of them is refused with `invalid_grant`, not replaced by the list.
3. The client's `resource` parameter may only narrow what is granted, from the claim or from the list, as before.
4. With neither the claim nor a list, the grant is refused with `invalid_grant`, which the draft requires, instead of `invalid_target`.
5. The audit row records `resource_from: idp_default` when the list was used.

## Consequences

- Omega works with IdPs that leave the claim out, Keycloak first.
- For such an IdP the audience comes from the operator, per IdP, rather than from the IdP's decision. The IdP still decides that this client may act for this user toward Omega and with which scopes, and the `token.id_jag` policy still sees `context.requested_audience`. An operator who needs a per-client or per-user audience writes it there.
- A client that relied on `invalid_target` for a missing claim now gets `invalid_grant`.

## Scope fit

Rule 1 in [design-philosophy.md](../design-philosophy.md): Omega consumes the ID-JAG, and this follows the draft's processing rules for it. It belongs in Core with ADR 0011.
