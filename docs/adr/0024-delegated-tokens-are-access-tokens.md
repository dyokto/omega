# ADR 0024: Delegated tokens are RFC 9068 access tokens with RFC 8693 `act`

## Status

Accepted. Changes the token shape set by ADR 0011 (decision 4) and the token exchange it builds on.

## Context

`POST /v1/token/exchange` and the ID-JAG grant (ADR 0011) issued a JWT-SVID whose `sub` was the agent and whose `act.sub` was the user, with earlier hops nested so the user sat innermost. That reads RFC 8693 §4.1 backwards. There `act` names "the acting party to whom authority has been delegated": `sub` is the principal (the user), the outermost `act.sub` is the party acting now, and earlier actors nest inside it. A resource server that follows the RFC took Omega's agent for the principal and its user for the actor. visado, for one, checks that `act.sub` is the authenticated caller and reads the caller from `client_id` or `azp`, so it refused every Omega delegated token ([#269](https://github.com/dyokto/omega/issues/269)).

Putting the user in `sub` of a JWT-SVID is not an option. A JWT-SVID's `sub` is the SPIFFE ID of the workload presenting it (JWT-SVID §3), so any JWT-SVID verifier that ignores `act` would then authenticate the agent as the user.

## Decision

1. **Delegated tokens are RFC 9068 JWT access tokens.** The JOSE `typ` is `at+jwt`. `iss` is always set: the `--issuer-url`, or without one the trust domain's SPIFFE ID. The token carries `sub`, `aud`, `exp`, `iat`, `jti` and `client_id` (RFC 9068 §2.2). It is signed by the same key as JWT-SVIDs and verifies against `/v1/jwt/bundle`.
2. **`sub` is the principal; `act` follows RFC 8693 §4.1.** The outermost `act.sub` is the actor the token was issued to, and the actors before it nest inside, first actor innermost. `client_id` repeats the current actor, the party RFC 8693 §4.3 and RFC 9068 call the client. For the ID-JAG grant `sub` is the user rendered from the IdP template, `act` is `{sub: client}`, and the grant it came from moves to an `id_jag` claim (`idp`, `iss`, `sub`, `jti`).
3. **A JWT-SVID verifier refuses a delegated token.** Every JWT-SVID check in Omega (Workload API validation, `client_assertion`, the UI proxy's user token, the actor token of an exchange) now enforces JWT-SVID §3.1: `typ`, when present, is `JWT` or `JOSE`. A delegated token is accepted only where Omega parses it as an access token, which in turn refuses a JWT-SVID.
4. **Token exchange accepts both shapes as the subject.** `subject_token_type` is `urn:ietf:params:oauth:token-type:jwt` for a JWT-SVID or `urn:ietf:params:oauth:token-type:access_token` for a delegated token; Omega decides by the token's `typ`, not the declared type. Only a delegated subject token contributes prior actors. Any actor may extend a delegated subject token issued for a token-exchange audience (its holder may extend it whatever its audience): the new actor becomes the outermost `act`, and the holder before it nests inside. Which actors may extend a chain is the `token.exchange` policy's decision. The `act` of a JWT-SVID (the OIDC IdP that vouched for a person, `POST /v1/oidc/exchange`) is not a delegation and is not copied. The actor token must be a JWT-SVID. `requested_spiffe_id` must still equal the actor, and the response's `spiffe_id` is now the principal, with the actor in a new `client_id` field. `issued_token_type` is `urn:ietf:params:oauth:token-type:access_token`.
5. **A DPoP proof binds an unbound exchange result.** When neither the actor nor (for a self-exchange) the subject carries `cnf`, a `DPoP` header on the request binds the output to that key (`cnf.jkt`, `token_type: DPoP`), as the ID-JAG grant already did. A bad proof is refused. A PEP that requires sender-constrained `act` tokens, visado among them, can then accept the result.

## Consequences

Easier:

- A PEP that follows RFC 8693 and RFC 9068 reads Omega's delegated tokens as written: who the request is for (`sub`), who is calling (`act.sub`, `client_id`), and who called before.
- A JWT-SVID verifier that enforces JWT-SVID §3.1, as Omega's own and go-spiffe's `jwtsvid` do, cannot be tricked into treating an agent as the user it acts for. A verifier of the JWT bundle that ignores `typ` and `act` still could; the threat model lists this.

Harder:

- Breaking. A resource server that read the agent from `sub` or the user from `act.sub` must swap them, and must accept `typ: at+jwt`. One that validated delegated tokens as JWT-SVIDs (go-spiffe's `jwtsvid.ParseAndValidate`, for example) now refuses them by design. A client chaining exchanges sends the previous result with `subject_token_type` `access_token`, and a client that read the agent from the response's `spiffe_id` reads `client_id`.
- Cedar attributes keep their meaning, and for a JWT-SVID or ID-JAG subject without an `act` claim their values. A person's JWT-SVID from `POST /v1/oidc/exchange` used to contribute its IdP `act` to the chain, so `acting_for` was the raw IdP subject (`alice`) and `delegation_depth` counted one hop more. Now the chain starts at the person's SPIFFE ID: `acting_for` is that ID and the depth is one less. A policy that bounded `delegation_depth` for such chains admits one more hop, and one matching `acting_for like ".../humans/*"` now matches them.
- The output's `aud` is whatever the request names, and `iss` is the issuer that OIDC discovery advertises with the same `/v1/jwt/bundle`. A relying party federated with `--issuer-url` (a cloud IAM OIDC trust, for example) that keys trust on `sub` and checks neither `typ` nor `act` would read a delegated token as the person in `sub`. Such a relying party must reject `typ: at+jwt`, or the deployment restricts `requested_audience` through the `token.exchange` policy gate.
