# ADR 0033: Replaying state from the audit chain, read-only

## Status

Accepted.

## Context

The audit chain records every domain and stored-policy change with enough in its payload to rebuild them: a `domain.create` row carries the whole domain, an admin row the principal, a `policy.*` row the id, version and digests. During an incident the question is often "who administered `media` last Tuesday" or "which version of this policy was in force when that decision was made". The database only answers for now, and a backup only for when it was taken.

Event sourcing, where the log is the source of truth and state is derived from it, was considered and killed in [design-philosophy.md](../design-philosophy.md#event-sourcing-on-top-of-postgres): it would duplicate what the hash chain already gives and add schema-evolution and query costs with nothing Core or Plugin to show for it.

## Decision

1. **`omega audit replay domains|policies [--at <seq|time>]` rebuilds state from the chain and prints it in the shape of the list API**, under `items`, with the last row applied under `as_of`. It reads through the server (`GET /v1/audit`) or directly from the database with `--db`, opened read-only as `omega audit verify --db` opens it.
2. **The database stays the record.** Replay is a CLI that reads. The server never reads replayed state, no row is written for replay's sake, and nothing is rebuilt into the database. What the chain cannot carry is left out rather than added to it: stored policies come back without their text (the digest identifies it), and groups are not replayed.
3. **Only verified rows are replayed.** The rows read must chain from `GENESIS`, and are verified as `omega audit verify` verifies them, anchored on the last row read. A break at or before that row refuses the replay. A break after it is accepted only when every row read is keyed, so the state before a tampered row can still be read from a keyed chain; in an unkeyed one the rows before a break can have been rewritten with their hashes, so any break refuses. An accepted break is printed as `first_bad_seq`.
4. **A `reverted` row undoes what its change row did**, as the handler undid it in the database, and nothing when that change row was never written. The handler writes a `reverted` row only when its undo changed something: the chain cannot tell a re-grant of an existing admin from the first grant, so a `reverted` row after a re-grant would read as revoking the admin.
5. **The replay code lives next to the handlers that write the payloads** (`internal/server/api`), so a change to a payload and to its replay are made together. A test replays the chain after every write in a sequence of creates, updates, deletes, re-creates and reverted changes (with the `reverted` rows written), on SQLite and Postgres, and compares it with the list API.

## Consequences

Easier:

- The state at any row, or any time, can be read without a backup, from a copy of the database kept as evidence included.
- Replaying the whole chain and comparing with the live list shows a domain or policy changed in the database behind the API.

Harder:

- A new audited change to domains or stored policies needs its replay in the same change, or replay stops matching the list API. The comparison test catches it only for the writes it makes.
- A stored policy's audit row now carries the policy row's time, so `created_at` and `updated_at` come from the chain. Rows written before that carry a time a moment later.
- Without an audit keyring, rows rewritten from some point to the end verify and replay as written; only a checkpoint kept outside the database shows it (docs/audit.md). And without one, any break in the chain stops replay altogether.

## Scope fit

Rule 1 in [design-philosophy.md](../design-philosophy.md): *"Does Omega produce or consume the wire format?"*

Yes. The hash-chain format and its payloads are Omega's own; reading them back is the same kind of tool as `omega audit verify`. It is not event sourcing (decision 2).
