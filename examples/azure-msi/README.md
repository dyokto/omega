# examples/azure-msi

End-to-end demo of `omega server --azure-msi-attest`: an Azure workload enrolls with the access token its managed identity gets for omega, and a token for another resource is refused. It runs against a mock, so it needs no Azure subscription.

`make demo` builds and starts `mock-entra`, a Go binary that plays both sides: Microsoft Entra ID (tenant-specific v1.0 and v2.0 OpenID Connect metadata and the keys they name) and the managed-identity token endpoint a VM calls (`GET /metadata/identity/oauth2/token?resource=...` with `Metadata: true`). It then starts `omega server` with `--azure-msi-authority` pointing at the mock and checks three things:

| Check | Proves |
| --- | --- |
| `POST /v1/attest/azure-msi` returns `spiffe://omega.demo/azure/00000000-0000-4000-8000-0000000000cc/rg-demo/microsoft.managedidentity/userassignedidentities/web-id` | the token was validated against the tenant's keys and the ID rendered from its `xms_mirid` |
| the leaf verifies against `/v1/bundle` and carries that ID as its URI SAN | omega issued it, with the ID from the token rather than the CSR |
| a token the same identity got for `https://management.azure.com/` returns `401` | the audience check stops a token meant for another service |

## Run

```bash
make demo
```

The script tears itself down on exit; force a manual cleanup:

```bash
make down
```

## Adapt to Azure

Drop `--azure-msi-authority`, set `--azure-msi-tenant` to your tenant ID and `--azure-msi-audience` to the application ID URI of an app registration for omega, and on the VM request the token from `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=<that URI>`. Keep the whole resource ID in the template, as the demo does: omega refuses `{resource_name}` without the subscription, resource group, provider and type, since names repeat across them. [docs/attest-azure-msi.md](../../docs/attest-azure-msi.md) has the flags, the checks and the limits.
