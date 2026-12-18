# Join tokens

A join token lets a node agent get its own SVID, the one it presents to the control plane, on a machine with no platform identity to attest: bare metal, a VM outside a cloud, a laptop. A root admin creates a token for one SPIFFE ID, hands it to the node, and the agent redeems it once. It works like SPIRE's [`join_token`](https://github.com/spiffe/spire/blob/main/doc/plugin_server_nodeattestor_jointoken.md) node attestor, without SPIRE's registration entries. The design decision is [ADR 0027](adr/0027-join-token-attestor.md); the runnable demo is [`examples/join-token/`](../examples/join-token/).

## How it works

```mermaid
sequenceDiagram
  participant Admin as root admin
  participant CP as control plane
  participant A as agent
  Admin->>CP: POST /v1/join-tokens {spiffe_id, ttl_seconds} (mTLS)
  CP-->>Admin: token (shown once; CP keeps its SHA-256)
  Admin-->>A: token, out of band
  A->>CP: POST /v1/attest/join-token {token, csr} (no client certificate)
  CP-->>A: X.509-SVID for spiffe_id; token deleted
  Note over A: writes --client-cert / --client-key
  loop halfway through each SVID's validity
    A->>CP: POST /v1/svid {own spiffe_id, csr} (mTLS with current SVID)
    CP-->>A: renewed SVID
  end
```

## Creating a token

Join tokens are part of the identity role. When the server runs as two roles ([server-roles.md](server-roles.md)), point `omega join-token create` and the agent's `--server` at `omega server identity`, and give `--domain-root-admin` and `--join-token-id-prefix` to that role.

```bash
omega join-token create --server https://cp:8080 --server-ca ca.pem \
  --client-cert root.pem --client-key root.key \
  --spiffe-id spiffe://omega.local/nodes/n1 --ttl 10m
```

```json
{
  "token": "Qm9...",
  "id": "5e1c...",
  "spiffe_id": "spiffe://omega.local/nodes/n1",
  "expires_at": "2026-12-14T12:10:00Z"
}
```

| Rule | |
| --- | --- |
| Who may create | Under `--require-auth`, a `--domain-root-admin` only. Without it, anyone, since `POST /v1/svid` is open then too. |
| SPIFFE ID | Given explicitly; there is no default such as SPIRE's `spiffe://<td>/spire/agent/join_token/<token>`. It must be under a `--join-token-id-prefix` (e.g. `spiffe://omega.local/nodes/`), and under `--require-auth` the route is refused until one is set. A `--domain-root-admin` or `--ui-proxy` ID is refused whatever the prefix. These rules are checked again at redemption, so a token created before they changed is refused (`403`) and stays unspent. |
| Lifetime | `--ttl` (`ttl_seconds`), default 10 minutes as in SPIRE, at most 24 hours. |
| Use | Once. The row is deleted on redemption, expired or not, as SPIRE does. |
| Storage | The server keeps the SHA-256 of the token (`id`), never the token. With `--audit-hmac-key-file` each row is MAC'd, and a row that does not verify is refused. Without it rows are not authenticated, so anyone who can write the database can add a token for any identity, as they can forge the unkeyed audit chain; a server restarted without the key also accepts rows that were MAC'd. |
| Audit | `join_token.create` (`ok` in the same transaction as the row, or `deny`). A redemption spends the token and writes its `attest.join_token` `ok` row in one transaction; `error` follows if issuance then fails. Refusals (an unknown or expired token, a stored row that fails its MAC check, an identity no longer allowed) are recorded as `deny` at most once a minute for each kind, with the number in between as `suppressed`, because the route needs no client certificate. The server also logs every row that fails its MAC check. Expired rows are deleted without an audit row, both on a redemption attempt and when the next token is created, so a `join_token.create` with no matching `attest.join_token` `ok` is a token that was never redeemed: it expired, or is still live until its `expires_at`. |

## Running the agent

```bash
omega agent --server https://cp:8080 --server-ca ca.pem \
  --client-cert /var/lib/omega/agent.pem --client-key /var/lib/omega/agent.key \
  --join-token-file /var/lib/omega/join-token --map uid=1000,id=spiffe://omega.local/media/web
```

`--join-token` takes the token on the command line instead.

- `--join-token` needs an https `--server` and both `--client-cert` and `--client-key`: they are where the agent writes the SVID, mode `0600`, and where it reads it back.
- If those files already hold an SVID valid for at least another minute that chains to the control plane's bundle (`GET /v1/bundle`), the agent uses it and does not send the token. An SVID from another CA or trust domain is replaced by redeeming the token. A restart within the SVID's lifetime therefore needs no new token.
- Flags are checked before the token is sent, so a mistake in, say, the local PDP flags does not spend it.
- A new SVID is written key first, then certificate, each replaced atomically, with the old key kept as `<key>.prev` until the certificate is in place. If the agent stops in between, the next start puts the old key back.
- The agent renews halfway through each SVID's validity through `POST /v1/svid`, which under `--require-auth` lets a caller renew only its own identity. A failed renewal is retried every ten seconds. If the agent is down past the SVID's expiry, it needs a new token.
- The control-plane listener must let the agent in before it has a certificate, and must trust the SVIDs Omega issues:
  - `--client-cert-optional` ([ADR 0012](adr/0012-optional-client-certificates.md)), so `POST /v1/attest/join-token` is reachable without a client certificate.
  - `--client-ca` must include Omega's own CA (`GET /v1/bundle`), so the redeemed SVID authenticates.

## Limits

- The token is a bearer credential until it is used or expires. Anyone who sees it first gets the identity; keep TTLs short and pass tokens over a channel you trust.
- `--join-token` on the command line is visible in the process list until the agent redeems it; use `--join-token-file`.
- One token gives one SPIFFE ID. Workload identities are still decided by `--map` or `--k8s-workload-attestor`; under `--require-auth` the agent's SVID cannot mint them (see S3 in the [threat model](threat-model.md)).
- There is no list or revoke endpoint. A token that should not be used is left to expire.
- An enrolled identity cannot be revoked either: Omega has no SVID revocation ([ADR 0003](adr/0003-short-lived-svids-no-revocation.md)), and the agent renews its SVID for as long as it runs. To cut a node off, block it at the network, or stop trusting it in policy.
