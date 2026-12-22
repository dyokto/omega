# ADR 0030: Server-side attestation of Azure managed identities by their access token

## Status

Accepted.

## Context

[ADR 0029](0029-server-side-aws-instance-identity-attestation.md) gave EC2 instances an enrollment path. The Azure counterpart is the managed identity: Azure gives the resource a service principal and a local endpoint (IMDS on a VM) that returns a Microsoft Entra ID access token for whatever resource it names. SPIRE's `azure_msi` node attestor uses the same token.

Unlike the EC2 document, the token is a JWT with an audience, an issuer, an expiry and keys published through OpenID Connect discovery, so it looks like an ID token from an external IdP and could in principle go through `POST /v1/oidc/exchange`. It does not fit there: that path issues a JWT-SVID for a person, its template has no access to `tid`, `oid` or the resource ID, and it refuses a `/` in any claim it substitutes, which rules out `xms_mirid`. A managed identity is a workload and should get an X.509-SVID like the other attestation paths.

## Decision

1. **The server attests, at `POST /v1/attest/azure-msi`, next to the other `/v1/attest/` routes.** The request carries the token and a CSR, and the response has the same shape. Like `POST /v1/attest/k8s`, a rejected token is a `401`, and Entra ID being unreachable is a `502` and not a security event. The deny is audited only when the token was signed by an allowed tenant; anything else is counted in a metric, since anyone can send it.
2. **Validation follows Microsoft's guidance for tenant-specific metadata.** For each `--azure-msi-tenant`, omega reads both the v1.0 and v2.0 OpenID Connect metadata of that tenant (managed identities get v1.0 tokens unless the resource asks for v2.0, and the two carry different issuers) and accepts a token only when its `iss` equals one of those `issuer` values exactly and its RS256 signature verifies with a key from that document's JWKS. `tid` must name a configured tenant, `aud` must be one of `--azure-msi-audience`, `exp` must be present. Metadata is fetched on the first token, not at startup, so omega starts without reaching Entra ID; keys are fetched again on an unknown `kid` (at most every 30 seconds) and once a day. If the daily fetch fails the cached keys serve for one more day, then enrollment fails until Entra ID answers. Concurrent tokens share one fetch, a failure is not retried for 5 seconds, and a caller stops waiting when its request ends. Redirects to plain http are not followed, and Entra's error bodies are not passed to the client. Tokens over 16 KiB are refused before parsing.
3. **The audience is required.** A managed identity can ask for a token for any resource, so without an audience check a token the workload sent to Azure Resource Manager could be replayed to omega. There is no default audience.
4. **Only managed identities enroll.** A token with `scp`, or with an `idtyp` other than `app`, was issued for a signed-in user and is refused. A client-credentials token of an ordinary service principal carries neither, so `idtyp` alone would let any service principal of the tenant that can get omega's audience enroll. omega also requires `xms_mirid`, the Azure resource ID of the identity, which Entra puts only in managed-identity tokens. Microsoft's claims reference does not list it, so this rests on observed behaviour; if Entra ever drops the claim, enrollment fails closed rather than open.
5. **The SPIFFE ID comes from documented claims by default.** `--azure-msi-svid-template` defaults to `{tenant_id}/{object_id}` (`tid`, `oid`). `{subscription_id}`, `{resource_group}`, `{resource_provider}`, `{resource_type}` and `{resource_name}` are parsed from `xms_mirid`, which managed-identity tokens carry but Microsoft's claims reference does not list, and a template that uses them fails for a child resource ID. Their ASCII letters are lowercased, since Azure ignores case in resource IDs and may report another case than they were created with. Other letters stay as they are: Unicode lowercasing maps U+212A to `k`, which would give two resource groups one ID. Only a top-level resource ID fills them, and a template with `{resource_name}` but not the other four is refused at startup: a name is unique only within its subscription, group, provider and type, and a name alone would let a resource with the same name elsewhere take the ID.
6. **No single use.** The token expires and has an audience, so it is treated like a Kubernetes projected token: it can enroll again until it expires. The managed-identity endpoint caches tokens, so a restarted workload commonly gets the same token back, and refusing it would lock the workload out until the token expired.

## Consequences

Easier:

- An Azure workload with a managed identity enrolls with one IMDS call; omega needs no Azure credentials and no role on the subscription.
- Sovereign clouds work through `--azure-msi-authority`.

Harder:

- A token is a bearer credential for its lifetime: whoever obtains one can enroll as the identity until it expires.
- Resource-based names depend on an undocumented claim.
- The identity is the resource's; processes on one VM cannot be told apart.
- No selectors from the Azure Resource Manager API (VM tags, scale set, network): omega would need an Azure credential and a role to read them.

## Scope fit

Rule 3 in [design-philosophy.md](../design-philosophy.md): *"Is it an upstream system Omega depends on but does not own?"*

Yes. The token and the keys that sign it belong to Microsoft Entra ID; this is the Azure implementation of the workload attestor seam on the server, next to the Kubernetes and EC2 ones.
