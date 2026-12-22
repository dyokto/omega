# Azure managed identity attestation

`--azure-msi-attest` lets an Azure resource with a [managed identity](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/overview) (a VM, a scale set, App Service, Container Apps and so on) get its first X.509-SVID from `POST /v1/attest/azure-msi` by presenting a Microsoft Entra ID access token it obtained for omega. omega validates the token against the tenant's published signing keys, checks issuer, tenant and audience, and derives the SPIFFE ID from the token, not from the request. Like the other `/v1/attest/` routes it is an enrollment path, open to callers without a client SVID under `--require-auth` when the listener runs with `--client-cert-optional`; after enrolling, the workload renews through `POST /v1/svid` with its SVID ([ADR 0030](adr/0030-server-side-azure-managed-identity-attestation.md)).

## Configuration

The token's audience is an app registration that stands for omega: register one (no secret or redirect URI is needed) and give it an application ID URI such as `api://<client-id>`. Managed identities request tokens for that URI.

```bash
omega server \
  --trust-domain example.com \
  --tls-cert /etc/omega/tls.pem --tls-key /etc/omega/tls-key.pem \
  --require-auth --client-ca /etc/omega/client-ca.pem --client-cert-optional \
  --azure-msi-attest \
  --azure-msi-tenant 00000000-0000-0000-0000-000000000000 \
  --azure-msi-audience 'api://<client-id>' \
  --azure-msi-svid-template 'spiffe://example.com/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_type}/{resource_name}'
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--azure-msi-attest` | `false` | Serve `POST /v1/attest/azure-msi` |
| `--azure-msi-tenant` | required | Tenant IDs (GUIDs, as `tid` carries them) whose managed identities may enroll; repeat or comma-separate |
| `--azure-msi-audience` | required | Values `aud` must match: omega's application ID URI, or its client ID (v2.0 tokens carry the client ID) |
| `--azure-msi-authority` | `https://login.microsoftonline.com` | Entra authority host; set it for a sovereign cloud |
| `--azure-msi-svid-template` | `spiffe://omega.local/azure/{tenant_id}/{object_id}` | SPIFFE ID template; the result must be in `--trust-domain`, which is checked at startup |

The audience is required because a managed identity can get a token for any resource, and the token's signature and issuer are the same whichever it asks for. Without an audience check, a token the workload sent to Azure Resource Manager or Key Vault could be replayed to omega by anyone who saw it.

## Enrolling

On an Azure VM:

```bash
TOKEN=$(curl -s -H 'Metadata: true' \
  'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=api://<client-id>' |
  jq -r .access_token)
openssl ecparam -name prime256v1 -genkey -noout -out svid.key
openssl req -new -key svid.key -subj /CN=vm -out svid.csr
jq -n --arg token "$TOKEN" --rawfile csr svid.csr '{token: $token, csr: $csr}' |
  curl -s https://omega.example.com/v1/attest/azure-msi \
    -H 'content-type: application/json' --data @-
```

A user-assigned identity adds `&client_id=...` (or `object_id`, `msi_res_id`) to the query. App Service and Container Apps expose the same token through `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` instead of the VM address. The response carries `spiffe_id`, `svid`, `bundle` and `expires_at`.

## Checks

omega reads the tenant's OpenID Connect metadata from `{authority}/{tenant}/.well-known/openid-configuration` (v1.0 tokens, issuer `https://sts.windows.net/{tenant}/` in the global cloud) and `{authority}/{tenant}/v2.0/.well-known/openid-configuration` (v2.0 tokens), on the first token rather than at startup, and the JWKS each names. Then, as [Microsoft's token validation guidance](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-tokens) describes:

1. The token is a JWT signed with RS256 by a key in the JWKS of the metadata document whose `issuer` equals the token's `iss`; `tid` names a configured tenant and the issuer must be that tenant's. The JWKS is fetched again when a `kid` is unknown (at most every 30 seconds) and once a day, the interval Microsoft suggests. If Entra ID cannot be reached for that daily fetch, the cached keys keep working for another day, then enrollment fails with `502` until it can. A failed fetch is not retried for 5 seconds, and concurrent tokens share one fetch.
2. `aud` is one of `--azure-msi-audience`; `exp` is present and, like `nbf`, holds with a minute of leeway.
3. The token is at most 16 KiB; `oid` is present, and the token was issued to the identity itself: a token with `scp`, or with an `idtyp` other than `app`, was issued for a signed-in user and is refused.
4. `xms_mirid` holds an Azure resource ID (`/subscriptions/{sub}/resourceGroups/{rg}/providers/...`). Entra puts it only in managed-identity tokens, so a client-credentials token of an ordinary service principal, which passes step 3, is refused here.

A rejection is answered with `401`. A token not shown to come from an allowed tenant (unparseable, a tenant or issuer not configured, an unknown key, a bad signature) is counted in `omega_attest_refusals_unaudited_total{kind="azure_msi"}` and not audited, since anyone can send one. A rejected token signed by an allowed tenant is audited as `attest.azure_msi` with `decision=deny`, and so is one that still cannot be issued for (the template renders outside `--trust-domain` or needs resource fields a child resource ID lacks, a bad CSR, the CA down; `400` or `502`). Each identity gets at most one deny row a minute; the rest are counted in the same metric, and the next row carries their number as `suppressed`. Entra ID being unreachable is a `502` and is not audited, as for the Kubernetes path. No SVID is returned unless the enrollment's audit record is written.

## Naming

| Placeholder | Source |
| --- | --- |
| `{tenant_id}` | `tid` |
| `{object_id}` | `oid`, the identity's service principal object ID; stable for the life of the identity |
| `{subscription_id}`, `{resource_group}`, `{resource_provider}`, `{resource_type}`, `{resource_name}` | `xms_mirid`, the Azure resource ID of the identity: the user-assigned identity, or for a system-assigned one, the resource it belongs to. ASCII letters are lowercased, since Azure does not keep one case for resource IDs. A resource group name may contain parentheses or non-ASCII letters, which a SPIFFE ID cannot; a template with `{resource_group}` then fails with `400` |

A resource name is unique only within its subscription, resource group, provider and type, so omega refuses at startup a template that uses `{resource_name}` without the other four. Only a top-level resource ID (`/subscriptions/{sub}/resourceGroups/{rg}/providers/{ns}/{type}/{name}`) fills them; a child resource, such as an App Service slot, leaves them empty.

`xms_mirid` is present in managed-identity tokens but is not in Microsoft's [access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), which also warns that claims may change. A token without the claim is refused (step 4); a template that uses the resource placeholders fails with `400` for a child resource ID. `{object_id}` relies only on documented claims. A system-assigned identity's object ID changes when the resource is deleted and recreated; a user-assigned identity's survives it.

## Limits

- Telling a managed identity from another service principal rests on `xms_mirid`, which Microsoft does not document. If Entra stops sending it, every token is refused, not accepted. Every managed identity in the tenant that can get a token for omega's audience can enroll; use a template whose IDs your policies name explicitly, and do not write policies that grant by trust domain alone.
- The token is a bearer token. Until it expires, which can be hours away, anyone who obtains it can enroll as the identity again; there is no single use, as there is none for Kubernetes tokens. Keep omega's audience out of logs and proxies.
- The identity is the resource's, shared by every process on it that can reach the metadata endpoint.

[`examples/azure-msi`](../examples/azure-msi/README.md) runs the flow against a mock Entra ID and token endpoint, with no Azure subscription.
