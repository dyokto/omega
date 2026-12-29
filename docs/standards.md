# Standards

Which specifications Omega implements. [conformance-spiffe.md](conformance-spiffe.md) and [conformance-authzen.md](conformance-authzen.md) go through the SPIFFE documents and AuthZEN 1.0 section by section and list the deviations.

| Layer | Standard | Status |
| --- | --- | --- |
| Workload identity | SPIFFE / SPIRE compatible (X.509-SVID, JWT-SVID, Workload API) | implemented |
| CA backend (Plugin) | disk default + Vault PKI + step-ca + AWS PCA ([docs](ca-aws-pca.md)) + GCP CAS + Azure Key Vault, all on the `identity.Authority` seam | disk + vault-pki + step-ca + aws-pca + gcp-cas + azure-keyvault shipped |
| Authorization | OpenID AuthZEN 1.0 | implemented |
| Federation | SPIFFE federation (trust bundle exchange) | implemented |
| Token binding | RFC 8705 (mTLS-bound) | implemented |
| OIDC discovery | OpenID Connect Discovery 1.0 (for JWT-SVID consumers) | implemented |
| Token exchange | RFC 8693 (nested `act`), RFC 9068 JWT access tokens | implemented |
| Agent authorization | ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant), RFC 9449 DPoP | implemented |
| AI agent identity | MCP (Anthropic), A2A (Google) | example |
| Multi-domain identity | IETF WIMSE | tracked |
| OIDC IdP federation | OIDC ID-token-in, omega JWT-SVID-out (`POST /v1/oidc/exchange`)| implemented |
| Provisioning | SCIM 2.0 | implemented |
| Cryptography | NIST FIPS 203 / 204 / 205 (ML-KEM / ML-DSA / SLH-DSA) | tracked |

## Clients

Any AuthZEN 1.0 client and any SPIFFE Workload API library works with Omega. The HTTP API is described in [`api/openapi.yaml`](../api/openapi.yaml). The Workload API is served by `omega agent` over a Unix socket: `FetchX509SVID`, `FetchX509Bundles`, `FetchJWTSVID` and `FetchJWTBundles`.

[dyokto/omega-java](https://github.com/dyokto/omega-java) and [dyokto/omega-python](https://github.com/dyokto/omega-python) are archived and not maintained.
