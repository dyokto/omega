# Audit chain: verifying it, and what to do when it breaks

Every decision, issuance and admin change Omega makes is appended to a hash-chained audit log, which can be forwarded as it is written to a webhook ([`examples/audit-siem`](../examples/audit-siem/)) or an OTLP collector ([`examples/audit-otlp`](../examples/audit-otlp/)). This page explains how the chain is built, how to check it with `omega audit verify`, and what to do when the check fails. The threats it addresses, and the ones it does not, are in the [threat model](threat-model.md#t1-tampering-with-the-audit-log).

## How the chain is built

Each row of the `audit_log` table holds `seq`, `ts`, `kind`, `actor`, `subject`, `decision`, `payload`, `prev_hash`, `hash` and `key_id`. `seq` is assigned by the database (SQLite `AUTOINCREMENT`, Postgres `BIGSERIAL`) and never reused. The server appends one row at a time, under a lock, and inside the transaction that writes it:

1. `prev_hash` is the `hash` of the row with the highest `seq`, or `GENESIS` for the first row.
2. `hash` is computed over `seq|ts|kind|actor|subject|decision|payload|prev_hash`, with `ts` in Unix nanoseconds. Without `--audit-hmac-key-file` it is a plain SHA-256 and `key_id` is `unkeyed`. With a keyring it is HMAC-SHA-256 under the active key, with `|keyid|<key_id>` added to the input so the key id cannot be changed without breaking the MAC.
3. The first keyed row's `seq` is recorded once in `audit_meta` as `keyed_from_seq`. From then on an unkeyed row at or after it is treated as forged.

Verification walks the rows in `seq` order from `GENESIS`, recomputes each `hash` under the key its `key_id` names, checks that each `prev_hash` is the `hash` of the row before, and stops at the first row that fails. It reports:

| Field | Meaning |
| --- | --- |
| `valid` | `true` when no row failed and the chain still holds the checkpoint, if one was given |
| `first_bad_seq` | The first row that failed, `0` if none |
| `reason` | Why that row failed (see [Locate the break](#2-locate-the-break)) |
| `truncated` | With a checkpoint: the chain no longer holds its head, or has fewer rows than it |
| `count`, `head_hash` | Rows walked and the last one's `hash`: the next checkpoint |

The walk only shows that the rows agree with each other. Anyone who can write the database and computes SHA-256 can rewrite an unkeyed chain from a row to the end so that it verifies, and anyone can delete rows from the end. The keyring makes the first impossible without the key; only a checkpoint kept outside the database catches the second.

## Running the check

```bash
# Through the control plane (GET /v1/audit/verify). Under --require-auth,
# pass a client certificate as for the other admin commands.
omega audit verify --server https://omega.example:8443 \
  --server-ca ca.pem --client-cert admin.pem --client-key admin-key.pem

# Directly in the database, read-only: works while the server is down,
# and on a copy. A keyed chain needs the server's keyring.
omega audit verify --db /var/lib/omega/omega.db --audit-hmac-key-file /etc/omega/audit-keyring.json
omega audit verify --db 'postgres://omega_ro@db/omega?sslmode=verify-full'
```

`--db` opens the database without applying the schema and, on SQLite, with writes refused, so a mistyped path is an error rather than a new empty database. SQLite can still create or checkpoint the `-wal` and `-shm` files of a database in WAL mode, so run it on a copy of a database kept as evidence. For Postgres, use a role that can only read `audit_log` and `audit_meta`. Without `--audit-hmac-key-file`, a keyed chain cannot be checked and the command exits `2` at the first keyed row.

The result is printed as JSON. When the chain is broken it also prints the row at `first_bad_seq` and the row before it, under `rows`.

| Exit status | Meaning |
| --- | --- |
| `0` | The chain verifies (and still holds the checkpoint, if one was given) |
| `1` | It is broken at `first_bad_seq`, or truncated below the checkpoint |
| `2` | It could not be checked: bad flags, the server or database could not be reached, or a keyed row and no keyring |

## Keeping checkpoints

`count` and `head_hash` from a clean run are a checkpoint. Store them somewhere the database's writers cannot change (a ticket, a signed commit, an object-locked bucket) and pass them back on the next run:

```bash
omega audit verify --expected-head 9f2c...e1 --expected-count 48213
```

The run then also fails, with `truncated: true`, when the newest rows were deleted, which the walk alone cannot see. A scheduled job that runs this, records the new checkpoint only on exit `0`, and alerts on `1` and `2` is the intended way to watch the chain.

## When verification fails

### 1. Preserve the evidence

Before anything else, copy the database as it is: the SQLite file with its `-wal` and `-shm` files (or `sqlite3 omega.db ".backup evidence.db"`), or a `pg_dump` of the Postgres database. Record the command output, including `rows`. Do not restart the server with a different `--audit-hmac-key-file`, do not edit or delete rows, and keep the server's logs and the receivers of `--audit-webhook-url` and `--audit-otlp-endpoint`. Run further checks on the copy with `--db`.

The server keeps running and appending: new rows chain onto the current last row. A broken row is not otherwise acted on, except that a stored policy whose audit row no longer verifies under the keyring stops the stored policies from loading ([policies.md](policies.md#when-the-stored-set-does-not-load)).

### 2. Locate the break

`reason` says which check the row at `first_bad_seq` failed.

| `reason` | What failed | Usual causes |
| --- | --- | --- |
| `hash` | The row's `hash` is not the hash of its own fields | The row was edited after it was written |
| `prev_hash` | The row's `prev_hash` is not the `hash` of the row before | The row before was deleted (it is missing from `rows`), the row before was rewritten together with its `hash` (possible only in an unkeyed chain), or this row was inserted or its `prev_hash` edited |
| `unknown_key` | The row is keyed under a `key_id` the verifier does not hold | The server was restarted with a keyring that lacks a retired key, or without `--audit-hmac-key-file` at all; or the `key_id` was edited |
| `downgrade` | An unkeyed row at or after `keyed_from_seq`, or after a keyed row | A row forged without the key, or the server ran for a while without `--audit-hmac-key-file` after the chain was keyed |
| `checkpoint` | Only with `--from-seq`: that row is gone, or its `hash` is no longer `--from-hash` | A mistyped checkpoint, or the row was deleted or rewritten after the break was recorded |
| (none), `truncated: true` | Every row verifies, but the checkpoint's head is gone or there are fewer rows | Rows at the end were deleted. On SQLite, the next row then has a gap before its `seq`; on Postgres, a gap can also come from a rolled-back transaction |

`unknown_key` is a configuration problem until shown otherwise: `SIGHUP` refuses a keyring that drops a key, but a restart reads the file fresh. Put the missing key back in the keyring file and verify again. If no one ever had a key with that id, treat the row as forged. A `downgrade` caused by running without the keyring is still a break: those rows carry no MAC, so nothing shows they were not written by someone else.

The walk stops at the first break, so it says nothing about later rows. Check them as in step 4 before deciding how far the damage goes.

### 3. Find out what changed

The row as it was written may still exist outside the database:

- the webhook and OTLP receivers got every row when it was written, with `seq`, `hash` and `prev_hash` (OTLP as `omega.audit.*` attributes). A row edited after it was forwarded is not sent again, so the receiver holds the original; compare the two by `seq`. A row deleted after it was forwarded is still in the receiver;
- a database backup taken before the change, verified with `omega audit verify --db` on a restored copy;
- the server's log, for rows the server could not write (on a follower, for example).

In a keyed chain, a row that verifies is one the server wrote, as long as the key stayed out of the attacker's reach. In an unkeyed chain, a row that verifies only agrees with its neighbours: compare with a forwarded copy or a checkpoint to trust it.

### 4. Resume verification after the break

A walk from `GENESIS` fails at the same row for good, which hides any later change. Once the break is recorded, verify the rows after it from the row the walk reported, using the `hash` that row has now:

```bash
omega audit verify --from-seq 1042 --from-hash 5d1e...a7
```

The walk then starts after row `1042`. Row `1042` must still be stored with that hash, or the run fails with `reason: checkpoint` (a mistyped checkpoint, or the row was deleted or rewritten since), and the next row must chain onto it. `count` and the checkpoint's count are counted from there, so a checkpoint taken this way is only comparable with runs that pass the same `--from-seq` and `--from-hash`; keep all four values together. If this walk fails too, there is a second break: record it and repeat from that row.

The chain is never repaired in place. Recomputing hashes over edited or missing rows would make the database verify again and destroy the evidence of what happened; in a keyed chain it would also need the key, which is the property the keyring exists to provide. The break stays in the database, the recorded `--from-seq` and `--from-hash` say where verification resumed and why, and the forwarded copies hold the rows as they were.

Restoring the database from a backup taken before the change is the other way to get a chain that verifies from `GENESIS`, but it also rolls back domains, groups, stored policies and everything else written since. Only the audit rows written in between can be recovered, from the forwarded copies, and they cannot be put back into the chain with their original hashes.

## Replaying state as of a point in the chain

`omega audit replay` rebuilds the domains or the stored policies as they were at a point in the chain, from the chain alone, and prints them as `GET /v1/domains` and `GET /v1/policies` list them:

```bash
# Through a seq: the state right after row 1042 was written.
omega audit replay domains --at 1042 --server https://omega.example:8443 \
  --server-ca ca.pem --client-cert admin.pem --client-key admin-key.pem

# Up to a time, on a copy of the database kept as evidence.
omega audit replay policies --at 2026-12-01T09:00:00Z \
  --db evidence.db --audit-hmac-key-file /etc/omega/audit-keyring.json
```

The output is `{"as_of": {"seq", "ts", "hash"}, "first_bad_seq": 0, "items": [...]}`, where `as_of` is the last row applied and `first_bad_seq` is a break after it (see below), `0` when there is none. Without `--at` the whole chain is replayed, and the result should equal the live list; when it does not, the database was changed behind the API. With a time, the rows are applied in `seq` order up to the first one written after it, so the result is always a prefix of the chain.

What it can rebuild is what the rows carry:

| Resource | Rows | What comes back |
| --- | --- | --- |
| Domains | `domain.create`, `domain.delete`, `domain.admin.add`, `domain.admin.remove` | Every field, admins included. A `reverted` row undoes what its change row did, as the server undid it in the database. The server writes one only when it did undo something; a grant of an existing admin whose row failed leaves none. |
| Stored policies | `policy.create`, `policy.update`, `policy.delete` | Id, version, digest, ETag, and who created and last changed it, and when. Not the text, which the rows do not carry; the digest identifies it. Policies read from `--policy-dir` are not in the chain. |

Groups are not replayed: `group.create` does not record the group's description, and SCIM changes membership without a row per group. Rows of the stored policies written before this release record their time a moment after the policy row's `created_at` or `updated_at`, so those two fields can differ from the live list by that moment.

Before it applies anything, the replay checks that the rows it read chain from `GENESIS`, and has them verified as `omega audit verify` does (by the server, or in the database with `--db`), anchored on the last row it read. It refuses when the chain is broken at or before that row. A break after it is accepted only when every row replayed is keyed: their MACs show they are as the server wrote them, so the state before a tampered row can still be read. In an unkeyed chain, or one with unkeyed legacy rows among those replayed, any break refuses the replay, because the rows before a break can have been rewritten together with their hashes and the break only shows where the rewriting stopped. An accepted break is printed as `first_bad_seq` and on standard error.

The replay only reads. The database is the record of the current state, and nothing in the server reads replayed state; see [ADR 0033](adr/0033-audit-replay.md).

## Limits

- Without a keyring, an attacker who can write the database can rewrite the chain from any row to the end so that it verifies; only a checkpoint kept elsewhere, or a forwarded copy, shows it.
- Rows deleted from the end are caught only against a checkpoint, and only down to that checkpoint.
- `--from-seq` trusts the hash it is given. Take it from the recorded break, not from the database at the time of a later check.
- A replay is only as good as the chain: without a keyring, rows rewritten from some point to the end verify, and replay as written.
