# Agent enrolment with a join token

A control plane under `--require-auth` and a node agent that gets its own SVID by redeeming a single-use join token, then authenticates to the control plane with it.

See [docs/join-token.md](../../docs/join-token.md) for how it works and [ADR 0026](../../docs/adr/0026-join-token-attestor.md) for the design decision.

## Run

```bash
make demo
```

| Step | Expected |
| --- | --- |
| `omega join-token create` as a caller that is not a root admin | refused (403) |
| `omega join-token create` as the root admin, for the root admin's ID or for `people/bob` | refused (403): not allowed / not under `--join-token-id-prefix spiffe://omega.local/nodes/` |
| `omega join-token create` as the root admin | a token for `spiffe://omega.local/nodes/n1` |
| `omega agent --join-token-file` | redeems it with no client certificate and writes an SVID for `nodes/n1` to `--client-cert` |
| `POST /v1/svid` with that SVID, for its own ID / for the root admin's ID | 200 / 403 |
| redeem the same token again | 401 |
| restart the agent with the spent token | it keeps the SVID on disk and does not send the token |
| control plane `GET /v1/audit` | `join_token.create` (`deny` rows, `ok`) and `attest.join_token` (`ok`, `deny`) |

The script makes a throwaway CA with `openssl` for the server certificate and the callers' certificates. It boots the server once to create Omega's own CA, then restarts it with `--client-ca` set to both, since the agent's SVID comes from Omega's CA, and with `--client-cert-optional`, so the agent can redeem the token before it has a certificate. Renewal happens halfway through the SVID's 30 minutes, longer than the demo runs; the unit tests in `internal/agent/enroll` cover it. `make down` cleans up.
