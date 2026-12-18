# ADR 0031: Registered standard client_ids for the ID-JAG grant

## Status

Accepted. `examples/id-jag-dex` runs it in CI with Dex as the IdP: Dex puts its own client ID in the ID-JAG and the demo client authenticates with `private_key_jwt`. It has not been tried with a third-party EMA client.

## Context

[ADR 0011](0011-id-jag-authorization-grant.md) binds an ID-JAG to a
client authenticated by its SPIFFE ID, and requires the grant's
`client_id` to equal that SPIFFE ID. That works for a workload inside
the trust domain, but an MCP enterprise-managed authorization (EMA)
client is a standard OAuth client: the IdP knows it by a registered
`client_id`, and it holds no SPIFFE identity. Such a client cannot
complete the flow at Omega at all, however correct its ID-JAG is.

The grant is a bearer credential, so accepting a bare `client_id`
claim would let anyone who intercepts an ID-JAG redeem it. The
binding has to move to a proof the client can actually make.

## Decision

An operator may pre-register a client with `--id-jag-client`
(repeatable):

```text
--id-jag-client 'client_id=ema-app,spiffe_id=spiffe://<td>/agents/ema-app,jwks_file=./ema-app-jwks.json'
```

1. The registration binds one standard `client_id` to one SPIFFE ID in
   Omega's trust domain and to a set of public keys read from
   `jwks_file` at startup. Keys are never fetched from the client,
   and private keys in the file are refused.
2. The client authenticates with `private_key_jwt` (RFC 7523 §2.2):
   `client_assertion_type` is
   `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, and the
   assertion carries `iss` = `sub` = the registered `client_id`, an
   `aud` that is Omega's issuer as a single string (not the token
   endpoint, not an array, per rfc7523bis), `iat`, `exp` within
   `--id-jag-max-assertion-ttl`, an `nbf` if any no later than now
   plus a minute, and a `jti`. The signature must verify against the
   registered keys with an asymmetric algorithm, and a key whose JWK
   `alg` is set is used only for that algorithm. The assertion is
   single use, like a `spiffe_jwt` one. An unknown `client_id` and a
   signature that does not verify get the same error, so the
   endpoint does not reveal which client_ids are registered.
3. The ID-JAG's `client_id` must equal the registered `client_id`
   the client just proved. Everything else about the grant is
   unchanged: `typ`, exact `aud`, IdP signature, resource and scope
   narrowing, the Cedar `token.id_jag` gate, and the audit row.
4. Omega issues the token for the bound SPIFFE ID, so `act.sub`, the
   delegation chain, policy, and audit keep naming an identity in
   the trust domain. The token response's `client_id` is the
   registered `client_id`; the audit row records it as
   `registered_client_id` next to `client_auth: private_key_jwt`,
   and Cedar sees the same two values as `context.client_auth` and
   `context.registered_client_id` (empty for a SPIFFE client), so a
   policy can tell a registered client from a SPIFFE one bound to the
   same identity.
5. The SPIFFE paths (`spiffe_x509`, `spiffe_jwt`) are unchanged, and
   a `client_id` that is itself a SPIFFE ID cannot be registered.
   Exactly one client authentication method per request, as before.
6. `private_key_jwt` appears in the RFC 8414 metadata, with
   `token_endpoint_auth_signing_alg_values_supported`, only when at
   least one client is registered and the listener admits requests
   without a client certificate. `--id-jag-client` with `--client-ca`
   and without `--client-cert-optional` is refused at startup, since
   such a client could never reach the endpoint.
7. A `client_id` may not contain `|` (the replay cache keys a `jti`
   by `client_id|jti`). Each `client_id`, each SPIFFE ID, and each key
   (by its RFC 7638 thumbprint) is registered at most once, so one key
   cannot prove two client_ids. An unknown `client_id` still costs a
   signature check against a throwaway key, so neither the error nor
   the response time tells registered client_ids apart.
8. The issued token keeps the bound SPIFFE ID as its top-level
   `client_id` (the holder `/v1/token/exchange` checks), and its
   `id_jag` claim gains `client_auth` and, for a registered client,
   the registered `client_id`, so a resource server can see the token
   came from `private_key_jwt`.
9. A registration is valid for every trusted IdP by default. The
   optional `idp=<name>` key ties it to one `--id-jag-idp`; an ID-JAG
   from any other IdP is refused with `invalid_grant`, and a name that
   is not configured is refused at startup.

Deliberately not included: `client_secret` (a shared secret next to a
bearer grant is the weakest binding on offer, and Omega would have to
store it), dynamic client registration, and CIMD (fetching client
metadata from a `client_id` URL needs SSRF and redirect handling that
deserves its own decision).

## Consequences

Easier:

- A standard EMA client can redeem an ID-JAG at Omega with no SPIFFE
  identity and no shared secret, and the resulting token still
  extends through `/v1/token/exchange` under the bound SPIFFE ID.

Harder:

- Key rotation is an operator action: edit `jwks_file`, restart.
  There is no `jwks_uri` polling.
- Without `idp=`, a client_id that two trusted IdPs both issue to
  can redeem either one's grants; operators with more than one IdP
  should set it.
- The operator now owns the `client_id` to SPIFFE ID mapping. Two
  registrations cannot share a `client_id` or a SPIFFE ID, but
  nothing stops registering a client for an identity that also
  authenticates by SPIFFE; both paths then issue for it. A policy that
  must tell them apart reads `context.client_auth`.

New obligations:

- Try a third-party EMA client against it; the IdP side is checked
  with Dex, the client side only with the demo client.
- Decide separately whether CIMD is worth its fetch surface.

## Scope fit

Rule 1 in [design-philosophy.md](../design-philosophy.md): Omega
consumes the ID-JAG wire format and produces the delegated token.
Client authentication for that endpoint is part of consuming it.
Core.
