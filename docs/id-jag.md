# ID-JAG: letting an enterprise IdP authorize an AI agent

This page explains how Omega accepts an Identity Assertion JWT Authorization Grant (ID-JAG) and turns it into a delegated access token, and walks through the runnable demo in [`examples/id-jag/`](../examples/id-jag/). The design decision and its trade-offs are recorded in [ADR 0011](adr/0011-id-jag-authorization-grant.md).

## The problem

An AI agent acting for a user needs a token for a tool. Two parties have a say:

1. **The user's enterprise IdP** knows who the user is and decides which apps may act for them. Admins already manage that policy there.
2. **Omega** owns the agent's workload identity (its SPIFFE ID), the AuthZEN policy for the tool, and the audit trail.

Without a standard handoff, the agent either gets a broad long-lived credential or every tool runs its own consent flow. ID-JAG ([draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)) is the handoff: the IdP signs a short grant saying "this client may act for this user at that authorization server", and the authorization server (Omega here) issues the actual token.

## Who trusts whom

```mermaid
flowchart LR
  U((User alice))
  subgraph idp_sg [Enterprise IdP]
    IDP[IdP<br/>SSO + admin policy]
  end
  subgraph omega_sg [Omega trust domain]
    A[AI agent<br/>spiffe://omega.local/agents/claude-code]
    O[Omega<br/>POST /oauth2/token]
    P[(Cedar policy)]
    L[(Audit chain)]
  end
  T[MCP tool<br/>mcp://github-issue]

  U -- signs in --> IDP
  IDP -- "ID-JAG (aud = Omega)" --> A
  A -- "ID-JAG + JWT-SVID client assertion" --> O
  O -. trusts keys of .-> IDP
  O --> P
  O --> L
  O -- "delegated access token (sub = alice, act = agent)" --> A
  A -- Bearer --> T
  T -. verifies with Omega JWKS .-> O
```

Omega trusts the IdP only for ID-JAGs, through `--id-jag-idp`. The IdP never learns Omega's keys, and with `--require-auth` the agent never holds a credential that works without its own SPIFFE identity.

## The flow

```mermaid
sequenceDiagram
  autonumber
  actor U as alice
  participant A as AI agent
  participant I as Enterprise IdP
  participant O as Omega
  participant T as MCP tool

  U->>I: SSO login (through the agent's app)
  I-->>A: ID token (aud = agent's client_id at the IdP)
  A->>I: RFC 8693 token exchange<br/>requested_token_type = id-jag<br/>audience = Omega issuer, resource, scope
  Note over I: admin policy: may this client<br/>act for alice toward Omega?
  I-->>A: ID-JAG (typ oauth-id-jag+jwt, 5 min)
  A->>O: POST /oauth2/token<br/>grant_type = jwt-bearer, assertion = ID-JAG<br/>client_assertion = agent JWT-SVID (jwt-spiffe)
  Note over O: validate (next section), Cedar gate, audit
  O-->>A: at+jwt sub = alice, act.sub = agent<br/>expires no later than the ID-JAG
  A->>T: GET /tool/issues (Bearer)
  T-->>A: result, delegation_chain = [alice, agent]
```

Steps 1 to 5 happen at the IdP and are not Omega's concern. Omega's part starts at step 6, and that request is a standard RFC 7523 JWT bearer grant, not an RFC 8693 token exchange.

## What Omega checks

Every check below must pass. Once the client has authenticated, every refusal writes a `token.id_jag` deny row to the audit chain; requests that fail client authentication are only counted in the route metrics, so they cannot grow the chain. When the ID-JAG itself fails validation the client only sees `assertion could not be validated`; the reason is in the audit row, so a client cannot probe which issuers Omega trusts.

```mermaid
flowchart TD
  R[POST /oauth2/token] --> F{form-encoded,<br/>grant_type = jwt-bearer,<br/>no repeated params?}
  F -- no --> E1[400 invalid_request /<br/>unsupported_grant_type]
  F -- yes --> C{client authenticated by SPIFFE ID?<br/>mTLS X.509-SVID, or JWT-SVID<br/>client_assertion: sole aud = Omega issuer,<br/>no act / cnf, own trust domain}
  C -- no --> E2[401 invalid_client<br/>not audited]
  C -- yes --> V{ID-JAG verifies?<br/>iss is a trusted --id-jag-idp,<br/>signature by its JWKS,<br/>typ = oauth-id-jag+jwt,<br/>aud = exactly Omega issuer,<br/>exp / iat valid}
  V -- no --> E3[400 invalid_grant + audit deny]
  V -- yes --> B{profile rules<br/>sub, jti present,<br/>exp - iat within max TTL,<br/>client_id = authenticated SPIFFE ID,<br/>cnf.jkt needs a matching DPoP proof}
  B -- no --> E3
  B -- yes --> N{ID-JAG, or the IdP's resource= list,<br/>grants a resource, and requested<br/>resource / scope only narrow it?}
  N -- no --> E4[400 invalid_grant / invalid_target /<br/>invalid_scope + audit deny]
  N -- yes --> P{Cedar permits<br/>Action token.id_jag?<br/>default deny, always evaluated}
  P -- no --> E3
  P -- yes --> I[issue at+jwt for the user<br/>act.sub = client_id = client SPIFFE ID<br/>ttl = ID-JAG remaining life]
  I --> AU{allow row appended<br/>to the audit chain?}
  AU -- no --> E5[500 server_error,<br/>token withheld]
  AU -- yes --> OK[200 token]
```

Three checks carry most of the weight:

| Check | Attack it stops |
| --- | --- |
| `typ` must be `oauth-id-jag+jwt` | Replaying the user's ID token as if it were a grant. An IdP that issues both signs them with the same key, so only explicit typing tells them apart. |
| `aud` must be exactly Omega's issuer | Redeeming at Omega an ID-JAG the IdP issued for a different authorization server. |
| `client_id` must equal the authenticated SPIFFE ID | Another workload that intercepted the ID-JAG redeeming it. The grant is bound to the agent's identity, not to possession of the token. |

## The tokens

An ID-JAG as the demo IdP issues it (header, then claims):

```json
{ "alg": "ES256", "kid": "idp-1", "typ": "oauth-id-jag+jwt" }
```

```json
{
  "iss": "http://127.0.0.1:19100",
  "sub": "alice",
  "aud": "https://omega.demo.local",
  "client_id": "spiffe://omega.local/agents/claude-code",
  "jti": "9f1c...",
  "iat": 1791635624,
  "exp": 1791635924,
  "scope": "issues:read",
  "resource": "mcp://github-issue"
}
```

The token Omega issues for it is an RFC 9068 JWT access token (`typ: at+jwt`), shaped as [ADR 0024](adr/0024-delegated-tokens-are-access-tokens.md) describes. It is about the user (`sub`) and issued to the agent, which RFC 8693 §4.1 puts in `act` and RFC 9068 in `client_id`. `id_jag` records the grant it came from. Because of its `typ`, it is not a JWT-SVID, so a JWT-SVID verifier cannot mistake it for the user's own identity:

```json
{
  "iss": "https://omega.demo.local",
  "sub": "spiffe://omega.local/humans/corp/alice",
  "aud": "mcp://github-issue",
  "client_id": "spiffe://omega.local/agents/claude-code",
  "scope": "issues:read",
  "act": {
    "sub": "spiffe://omega.local/agents/claude-code"
  },
  "id_jag": {
    "idp": "corp",
    "iss": "http://127.0.0.1:19100",
    "sub": "alice",
    "jti": "9f1c...",
    "client_auth": "spiffe_x509"
  },
  "exp": 1791635924
}
```

`sub` is rendered from the `template=` of the `--id-jag-idp` entry (`spiffe://omega.local/humans/{idp}/{sub}` in the demo). The placeholders are the same as for `--oidc-idp`, and a claim value containing `/` is rejected so it cannot forge extra path segments.

## Extending the chain

The issued token has the same shape as a `POST /v1/token/exchange` result, passed as a `subject_token` of type `urn:ietf:params:oauth:token-type:access_token`. Its audience is the tool, so only the agent it was issued to may exchange it. The agent first exchanges it for a token-exchange audience (`--token-exchange-audience`, default `omega-internal`), which keeps the granted scope, and hands that to a sub-agent. A hop may narrow the scope but not widen it, so a token granted without scope never gains one. Each hop is gated and audited, and the user stays at the root:

```mermaid
flowchart LR
  J[ID-JAG<br/>user alice] -->|POST /oauth2/token| T1["at+jwt, aud = tool<br/>sub = alice<br/>act = {claude-code}"]
  T1 -->|POST /v1/token/exchange<br/>actor = claude-code SVID| T1b["at+jwt, aud = omega-internal<br/>sub = alice<br/>act = {claude-code}"]
  T1b -->|POST /v1/token/exchange<br/>actor = github-tool SVID| T2["at+jwt, aud = tool<br/>sub = alice<br/>act = {github-tool, act = {claude-code}}"]
  T2 -->|Bearer| Tool[MCP tool<br/>chain = alice → claude-code → github-tool]
```

## Configuration

```bash
omega server \
  --issuer-url https://omega.example.com \
  --require-auth --client-ca ./trust-bundle.pem --tls-cert ./server.pem --tls-key ./server-key.pem \
  --id-jag-idp 'name=corp,issuer=https://idp.example.com,template=spiffe://omega.example.com/humans/{idp}/{sub}' \
  --id-jag-max-assertion-ttl 5m \
  --policy-dir ./policies
```

| Flag | Meaning |
| --- | --- |
| `--issuer-url` | Required. An ID-JAG's `aud` must equal it, and so must the sole `aud` of a JWT-SVID client assertion. |
| `--id-jag-idp` | Repeatable. Trusts one IdP; its discovery document and JWKS are fetched on first use, and again after a day or when a token names an unknown `kid`. While the IdP does not answer, the last good copy stays in use for up to 7 days. One issuer per entry, and with several entries every template must contain `{idp}`. The optional, repeatable `resource=<uri>` key lists what an ID-JAG from this IdP grants when it has no `resource` claim; see [Limits](#limits). |
| `--id-jag-max-assertion-ttl` | Rejects ID-JAGs, and JWT-SVID client assertions, whose `exp - iat` is longer. Default 5m. |
| `--policy-dir` | Must contain a permit for the grant. Every grant is evaluated as `Action::"token.id_jag"` with `context.idp`, `context.requested_audience`, `context.client_auth` and `context.registered_client_id`, independent of `--enforce-token-exchange-policy`; with no permit every grant is denied, and `token.exchange` permits do not apply. |
| `--require-auth` + `--client-ca` | Required. Binds the ID-JAG to the agent: by default clients authenticate with their mTLS X.509-SVID (`spiffe_x509`). |
| `--client-cert-optional` | Optional. Also admits clients without a cert, which then authenticate with a short-lived, single-use JWT-SVID client assertion (`spiffe_jwt`), a bearer credential rather than mTLS proof of possession. Gated routes still require a client SVID. See [ADR 0012](adr/0012-optional-client-certificates.md). |
| `--id-jag-insecure-client-binding` | Development only. Lets `--id-jag-idp` start without `--require-auth`; clients then use a JWT-SVID client assertion that any caller could mint, so the binding does not hold. |
| `--id-jag-client` | Optional, repeatable. Registers a standard OAuth `client_id` that has no SPIFFE identity, bound to one SPIFFE ID and a JWKS file: `'client_id=ema-app,spiffe_id=spiffe://<td>/agents/ema-app,jwks_file=./ema-app-jwks.json'`. See below. |

Clients discover the endpoint at `GET /.well-known/oauth-authorization-server`. The document lists the jwt-bearer grant, the `urn:ietf:params:oauth:grant-profile:id-jag` profile and every SPIFFE client authentication method this listener lets through (`spiffe_x509` with `--client-ca`, `spiffe_jwt` when connections without a certificate are admitted), plus `private_key_jwt` when a client is registered, but never the trusted issuers.

Without a permit the grant is refused, so a deployment ships at least one. This one, which the demo loads, lets only AI agents acting for a federated human use the grant:

```text
permit (
  principal is Spiffe,
  action == Action::"token.id_jag",
  resource is Spiffe
) when {
  principal has kind &&
  principal.kind == "ai" &&
  principal.acting_for like "spiffe://omega.local/humans/*"
};
```

## Clients without a SPIFFE identity

An MCP enterprise-managed authorization client is a standard OAuth
client: the IdP knows it by a registered `client_id`, and it holds no
SPIFFE identity. `--id-jag-client` registers such a client, binding
its `client_id` to one SPIFFE ID in Omega's trust domain and to the
public keys in `jwks_file` (read at startup, never fetched from the
client). The client then authenticates with `private_key_jwt`
(RFC 7523 §2.2): a `client_assertion` of type
`urn:ietf:params:oauth:client-assertion-type:jwt-bearer` with
`iss` = `sub` = the `client_id`, an `aud` that is Omega's issuer
as a single string, and a single-use `jti`, signed by a registered
key. The ID-JAG's `client_id` must equal the registered
`client_id`; naming it without the assertion proves nothing. Omega
issues the token for the bound SPIFFE ID, so policy, the delegation
chain, and audit keep naming an identity in the trust domain, while
the token response carries the registered `client_id`. Cedar sees
`context.client_auth` (`private_key_jwt`) and
`context.registered_client_id`. With `--client-ca` the client also
needs `--client-cert-optional` to reach the endpoint without a
certificate; Omega refuses to start otherwise. The optional `idp=<name>`
key limits a client to ID-JAGs from that `--id-jag-idp`; without it the
client may redeem a grant from any trusted IdP that names its
`client_id`. One key may belong to only one `client_id`. The issued
token's `id_jag` claim carries `client_auth: private_key_jwt` and the
registered `client_id`, while the top-level `client_id` stays the
bound SPIFFE ID that holds the token. The token response's
`client_id` is the registered `client_id`, the name the client knows
itself by, so it differs from the token's `client_id` claim on
purpose: `/v1/token/exchange` and resource servers check the claim. There is no
`client_secret`, no dynamic registration, and no CIMD; key rotation
means editing `jwks_file` and restarting. The reasoning is in
[ADR 0031](adr/0031-registered-id-jag-clients.md). [`examples/id-jag-dex`](../examples/id-jag-dex/)
runs it with Dex as the IdP.

## Run the demo

```bash
cd examples/id-jag
make demo
```

The demo runs without `--require-auth`, like the other examples, so it passes `--id-jag-insecure-client-binding` and the agent's JWT-SVID comes from the open `POST /v1/svid/jwt`. Expect the development warning in `server.log`. It builds and starts three processes and then runs the agent:

```mermaid
flowchart LR
  subgraph procs [processes started by run-demo.sh]
    IDP["idp/ :19100<br/>stand-in enterprise IdP"]
    OM["omega server :18098<br/>--id-jag-idp corp<br/>--id-jag-insecure-client-binding"]
    TS["tool-server :19001<br/>from examples/mcp-a2a-delegation"]
  end
  C["client/<br/>the AI agent"] --> IDP
  C --> OM
  C --> TS
  TS -. JWKS .-> OM
  OM -. JWKS .-> IDP
```

What each client step shows, and what the script asserts afterwards:

| Step | What happens | Expected |
| --- | --- | --- |
| 1 | alice "signs in" at the IdP | an ID token for the agent |
| 2 | the agent exchanges it for an ID-JAG addressed to Omega | `issued_token_type = ...:id-jag` |
| 3 | the agent redeems the ID-JAG with its JWT-SVID | `delegation_chain = [humans/corp/alice, agents/claude-code]` |
| 4 | the agent calls the tool | the tool echoes the same chain |
| 5 | the raw ID token is presented as the grant | `invalid_grant`; the audit row says typ is `JWT`, not `oauth-id-jag+jwt` |
| 6 | another agent presents the same ID-JAG | `invalid_grant`: `client_id` does not match |
| check | `GET /v1/audit` | one `token.id_jag` allow row and two deny rows |

`make down` stops everything and removes `/tmp/omega-id-jag-demo`.

[`examples/id-jag-dex/`](../examples/id-jag-dex/) runs the same agent against [Dex](https://dexidp.io/), which issues ID-JAGs from a pinned commit, and lists the Dex settings Omega needs: `aud` must be Omega's issuer and `client_id` the agent's SPIFFE ID.

## Limits

These follow from the draft or are deliberate. ADR 0011 explains each.

| Limit | Why |
| --- | --- |
| The issued token never outlives the ID-JAG (minutes, not the draft example's day) | Delegated authority must not outlive its grant; the client re-presents the ID-JAG or asks its IdP for a new one. |
| `jti` is required but not tracked for replay | The draft lets a client re-present the same ID-JAG until it expires. Binding to the client's SPIFFE ID is what stops theft. |
| DPoP-bound tokens need a DPoP-aware resource server | An ID-JAG bound with `cnf.jkt` is redeemed with a DPoP proof for that key, and the issued token is bound to it (`token_type: DPoP`). The resource server must verify the proof; see [ADR 0013](adr/0013-dpop-sender-constrained-tokens.md). |
| An ID-JAG without `resource` is refused unless its IdP has a `resource=` list | The token's audience must come from the IdP or the operator, not from the client. Some IdPs never set the claim (Keycloak's issuer refuses the `resource` parameter), so `resource=` on `--id-jag-idp` names the resources their grants cover ([ADR 0026](adr/0026-id-jag-default-resources.md)). Without it the grant is refused with `invalid_grant`. |
| JWT-SVID client authentication needs `--client-cert-optional` in production | Under `--require-auth` the listener requires a client cert by default, so only `spiffe_x509` gets through. `--client-cert-optional` admits JWT-SVID clients too ([ADR 0012](adr/0012-optional-client-certificates.md)), at the cost of making ungated routes such as `/metrics` reachable without a cert. |
| Omega only receives ID-JAGs | Issuing them is the IdP's job; Omega is not an end-user IdP. |
| The draft is not final | Claim names may still change; this endpoint tracks the draft. |
