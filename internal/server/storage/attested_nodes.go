package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ClaimAttestedNode records that node attested through kind with the
// given generation. It succeeds only when no earlier claim for the same
// node holds an equal or later generation, so one platform document
// cannot be used twice and an older one cannot be used after a newer
// one. The comparison and the write are one statement, so two replicas
// or two concurrent requests presenting the same document cannot both
// win. On success prev is the generation the claim replaced (0 if
// none), for ReleaseAttestedNode. Refused with ErrNotLeader on a replica
// that is not the leader.
func (s *Store) ClaimAttestedNode(ctx context.Context, kind, node string, generation int64) (claimed bool, prev int64, err error) {
	if !s.IsLeader() {
		return false, 0, ErrNotLeader
	}
	if kind == "" || node == "" {
		return false, 0, errors.New("attested node: kind and node are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, fmt.Errorf("claim attested node: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// prev must be the generation this claim replaces, or a release
	// could reopen a document that was used meanwhile. On SQLite every
	// transaction holds the write lock from BEGIN (_txlock=immediate). On
	// Postgres a row lock would cover nothing when the node has no row
	// yet, so claims on one node are serialized with a transaction-scoped
	// advisory lock instead.
	if s.driver == driverPostgres {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, kind+"/"+node); err != nil {
			return false, 0, fmt.Errorf("claim attested node: lock: %w", err)
		}
	}
	q := `SELECT generation FROM attested_nodes WHERE kind = ? AND node = ?`
	switch err := tx.QueryRowContext(ctx, s.rebind(q), kind, node).Scan(&prev); {
	case errors.Is(err, sql.ErrNoRows):
		prev = 0
	case err != nil:
		return false, 0, fmt.Errorf("claim attested node: read: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		s.rebind(`INSERT INTO attested_nodes(kind, node, generation, attested_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT (kind, node) DO UPDATE SET generation = excluded.generation, attested_at = excluded.attested_at
		 WHERE attested_nodes.generation < excluded.generation`),
		kind, node, generation, time.Now().UnixNano())
	if err != nil {
		return false, 0, fmt.Errorf("claim attested node: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("claim attested node: rows affected: %w", err)
	}
	if n == 0 {
		return false, 0, nil
	}
	if err := tx.Commit(); err != nil {
		return false, 0, fmt.Errorf("claim attested node: commit: %w", err)
	}
	return true, prev, nil
}

// ReleaseAttestedNode undoes a claim of generation that could not be
// used (issuance failed), putting back prev, or removing the node when
// prev is 0. It does nothing if a later claim has replaced generation
// since.
func (s *Store) ReleaseAttestedNode(ctx context.Context, kind, node string, generation, prev int64) error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	var err error
	if prev == 0 {
		_, err = s.db.ExecContext(ctx, s.rebind(`DELETE FROM attested_nodes WHERE kind = ? AND node = ? AND generation = ?`), kind, node, generation)
	} else {
		_, err = s.db.ExecContext(ctx, s.rebind(`UPDATE attested_nodes SET generation = ? WHERE kind = ? AND node = ? AND generation = ?`), prev, kind, node, generation)
	}
	if err != nil {
		return fmt.Errorf("release attested node: %w", err)
	}
	return nil
}
