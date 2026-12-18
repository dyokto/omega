# Node agents under `--require-auth`

A control plane that runs with `--require-auth` and `--agent-scope`, and a node agent that authenticates to it with its own SVID. The agent obtains SVIDs for the workloads it attests, but only for identities in its scope. See [ADR 0032](../../docs/adr/0032-agent-scoped-workload-issuance.md).

## Run

```bash
make demo
```

The server runs with `--agent-scope 'agent=spiffe://omega.local/nodes/,ids=spiffe://omega.local/apps/'`, and the agent presents an SVID for `spiffe://omega.local/nodes/n1`.

| Step | Expected |
| --- | --- |
| agent maps this user to `apps/web`, `omega svid fetch` and `omega svid jwt-fetch` | X.509-SVID and JWT-SVID for `apps/web`; `svid.issue.x509` and `svid.issue.jwt` rows with the agent as actor |
| a second agent with the same SVID maps this user to `db/main` | no SVID; a `deny` row with reason `out-of-scope` |
| `apps/outsider` (not an agent) asks for `apps/web` | `403`, audited with reason `not-agent` |
| the agent asks for `nodes/n2` or `platform/root` | `403` |
| the agent asks for `apps/api`; `apps/outsider` renews itself | `200` |
| no client certificate | refused at the TLS handshake |

The script makes a throwaway CA with `openssl` for the server certificate and the client SVIDs; the workload SVIDs come from Omega's own CA. It needs `openssl`, `curl` and `jq`. `make down` cleans up.
