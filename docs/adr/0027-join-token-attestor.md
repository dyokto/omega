# ADR 0027: Join tokens for agents with no platform identity

## Status

Accepted.

## Context

Under `--require-auth` the node agent presents an SVID to the control plane, through `--client-cert` and `--client-key`, for its local PDP and anything else it calls. Until now that SVID had to be issued and copied to the node by hand, and nothing renewed it. The server's only attestation path, `POST /v1/attest/k8s`, needs a Kubernetes ServiceAccount token, which a machine outside a cluster does not have. ADR 0020 lists "no node attestation of the agent itself" as a gap.

SPIRE's answer for such a machine is the `join_token` node attestor: an operator generates a one-time token (`spire-server token generate`, default TTL 600 seconds), the agent presents it once, and the server deletes it and issues the agent's SVID with the ID `spiffe://<td>/spire/agent/join_token/<token>`, to which registration entries can be attached. The questions are what the token is redeemed for, who may create one, and how the agent keeps the identity once it has it.

## Decision

1. **A token names the SPIFFE ID it is redeemed for.** `POST /v1/join-tokens` takes `spiffe_id` and `ttl_seconds` and returns the token once. Omega has no registration entries to hang an alias on, so the ID is given at creation rather than derived from the token, and there is no default ID.
2. **Only root admins create tokens, and only for node identities.** Under `--require-auth` only a `--domain-root-admin` may create a token. That alone would let a root admin mint any identity in the trust domain, which `POST /v1/svid` refuses even to root admins, and an SVID reaches every relying party, not just this control plane. So the ID must also be under a `--join-token-id-prefix` the operator sets for nodes (`spiffe://omega.local/nodes/`), and under `--require-auth` the route is refused until one is set. An ID that holds authority of its own, a root admin or a `--ui-proxy`, is refused whatever the prefix. The checks run again when the token is redeemed, so a token created under an earlier configuration, or a row written behind the API, cannot give a refused identity. Without `--require-auth` the route is open, since `POST /v1/svid` already issues any identity to anyone then.
3. **The server stores a hash, deletes on use, and audits both sides.** The token is 32 random bytes; the `join_tokens` table (SQLite and Postgres) keys rows by its SHA-256, so the database never holds a usable token. Creation and its `join_token.create` audit row commit in one transaction. Redemption deletes the row and then checks expiry, as SPIRE does, so an expired token is gone too; of two concurrent redemptions only the one whose delete removes the row wins. The delete and the redemption's `attest.join_token` row commit in one transaction, so a token is never spent without a record. Refusals of unknown or expired tokens come from callers with no certificate, so they are recorded at most once per minute with a count of the ones in between, as `--ui-proxy` refusals are (ADR 0023); `POST /v1/attest/k8s` and `POST /v1/oidc/exchange` now limit their deny rows the same way. Rows that fail their MAC check, and tokens whose identity is no longer allowed, are limited the same way, since a refused row stays in place and could be replayed; the server logs every MAC failure. Without an audit keyring rows are not authenticated, the same posture as the unkeyed chain. TTLs default to 10 minutes and are capped at 24 hours. With an audit keyring each row carries an HMAC under the active key, as the stored upstream CA rows are, so a database writer without the key cannot add a token.
4. **Redemption is an enrolment path.** `POST /v1/attest/join-token` sits beside `POST /v1/attest/k8s`: leader-only, not behind `requireSPIFFEAuth`, and reachable without a client certificate under `--client-cert-optional` (ADR 0012). The CSR is checked before the token is spent, so a malformed request does not burn it.
5. **The agent keeps the SVID in the files it already reads.** `omega agent --join-token` (or `--join-token-file`, which keeps the token out of the process list) checks its other flags, then redeems the token, writes the SVID and key to `--client-cert` and `--client-key` (key first, each replaced atomically, the old key kept as `.prev` until the certificate follows so an interrupted write can be undone), and lets the existing reloading transport pick them up. It renews halfway through each SVID's validity through `POST /v1/svid`, which under `--require-auth` already allows self-renewal and nothing else. On start, an SVID in the files with more than a minute left that chains to the control plane's `GET /v1/bundle` is used and the token is not sent (one from another CA is replaced by redeeming the token), so restarts within the SVID's lifetime need no new token. The CLI is `omega join-token create`.

## Consequences

Easier:

- An agent on any machine can be given an identity the control plane verifies, without a hand-copied certificate that expires after 30 minutes.
- The agent's own identity is renewed, so a long-running agent under `--require-auth` keeps its local PDP authenticated.

Harder:

- A token is a bearer credential until used or expired. Whoever redeems it first gets the identity; the window is the TTL.
- An agent down for longer than its SVID's validity needs a new token. SPIRE has the same property for an expired agent SVID.
- There is no list or revoke endpoint for tokens; one that should not be used is left to expire. Short TTLs keep that acceptable.
- An enrolled identity cannot be revoked: there is no SVID revocation (ADR 0003), and the agent renews for as long as it runs. Cutting a node off is done at the network or in policy.
- A redeemed token's row is deleted, not kept as a tombstone. A tombstone would not stop someone who can write the database, since they could delete it as easily; with an audit keyring they cannot write a row that verifies at all, and without one the database is already trusted (T2).
- Every deployment under `--require-auth` that wants join tokens has to decide on a node prefix first.
- The listener needs `--client-cert-optional` and a `--client-ca` that includes Omega's own CA, which an operator who had used only an external CA for client certificates has to add.
- This gives the agent an identity; it does not give workloads one. Under `--require-auth` the agent's SVID cannot mint workload SVIDs (S3), as ADR 0020 already notes for the Kubernetes workload attestor.

## Scope fit

Rule 3 in [design-philosophy.md](../design-philosophy.md): *"Is it an upstream system Omega depends on but does not own?"*

The attestor seam is a Plugin-layer surface. Join tokens are the case where there is no upstream system to ask, so the server vouches for the node itself, as SPIRE's built-in `join_token` attestor does; it sits beside the Kubernetes attestors (ADR 0020) rather than replacing them.
