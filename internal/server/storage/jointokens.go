package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"
)

// JoinToken is a single-use enrolment token as the store keeps it. The
// secret itself is never stored: ID is the hex SHA-256 of it, so a copy
// of the database does not hold a usable token.
type JoinToken struct {
	ID        string
	SPIFFEID  string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// ErrJoinTokenInvalid is returned by ConsumeJoinToken for a token that
// is unknown, already used or expired. The three are not told apart:
// a used token's row is gone, so they look the same.
var ErrJoinTokenInvalid = errors.New("join token is unknown, expired or already used")

// JoinTokenID is the store key of a join token secret.
func JoinTokenID(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// joinTokenMAC authenticates one stored row: a row is worth an SVID for
// its SPIFFE ID, so with an audit keyring a database writer without the
// key must not be able to add one or change what it grants.
func joinTokenMAC(secret []byte, t JoinToken) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("omega-join-token-v1"))
	for _, f := range []string{t.ID, t.SPIFFEID, t.CreatedBy,
		strconv.FormatInt(t.CreatedAt.UnixNano(), 10), strconv.FormatInt(t.ExpiresAt.UnixNano(), 10)} {
		m.Write([]byte(strconv.Itoa(len(f))))
		m.Write([]byte{':'})
		m.Write([]byte(f))
	}
	return hex.EncodeToString(m.Sum(nil))
}

// CreateJoinToken stores t and appends ev in one transaction, so a token
// exists only if its creation is on the audit chain. Expired tokens are
// pruned in the same transaction. With an audit keyring the row is
// MAC'd under the active key.
func (s *Store) CreateJoinToken(ctx context.Context, t JoinToken, ev AuditEvent) (AuditEvent, error) {
	if !s.IsLeader() {
		return AuditEvent{}, ErrNotLeader
	}
	if t.ID == "" || t.SPIFFEID == "" || !t.ExpiresAt.After(t.CreatedAt) {
		return AuditEvent{}, errors.New("join token: id, spiffe id and an expiry after creation are required")
	}
	var keyID, mac string
	if s.auditKeyring != nil {
		var secret []byte
		keyID, secret = s.auditKeyring.active()
		mac = joinTokenMAC(secret, t)
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuditEvent{}, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM join_tokens WHERE expires_at <= ?`), time.Now().UnixNano()); err != nil {
		return AuditEvent{}, fmt.Errorf("prune join tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		s.rebind(`INSERT INTO join_tokens(id, spiffe_id, created_by, created_at, expires_at, key_id, mac) VALUES (?, ?, ?, ?, ?, ?, ?)`),
		t.ID, t.SPIFFEID, t.CreatedBy, t.CreatedAt.UnixNano(), t.ExpiresAt.UnixNano(), keyID, mac); err != nil {
		if isUniqueViolation(err) {
			return AuditEvent{}, ErrAlreadyExists
		}
		return AuditEvent{}, fmt.Errorf("insert join token: %w", err)
	}
	if ev, err = s.appendAuditTx(ctx, tx, ev); err != nil {
		return AuditEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuditEvent{}, fmt.Errorf("commit: %w", err)
	}
	s.auditCommitted()
	return ev, nil
}

// ConsumeJoinToken redeems the token whose ID is id: it deletes the row
// and returns it, unless the token had expired by now. Of two
// concurrent calls for one token only one gets it, since only one
// delete removes the row. An expired token is deleted too. With an
// audit keyring a row whose MAC does not verify is refused and left in
// place for inspection.
func (s *Store) ConsumeJoinToken(ctx context.Context, id string, now time.Time) (JoinToken, error) {
	if !s.IsLeader() {
		return JoinToken{}, ErrNotLeader
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JoinToken{}, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var (
		t                = JoinToken{ID: id}
		created, expires int64
		keyID, mac       string
	)
	err = tx.QueryRowContext(ctx,
		s.rebind(`SELECT spiffe_id, created_by, created_at, expires_at, key_id, mac FROM join_tokens WHERE id = ?`), id,
	).Scan(&t.SPIFFEID, &t.CreatedBy, &created, &expires, &keyID, &mac)
	if errors.Is(err, sql.ErrNoRows) {
		return JoinToken{}, ErrJoinTokenInvalid
	}
	if err != nil {
		return JoinToken{}, fmt.Errorf("query join token: %w", err)
	}
	t.CreatedAt = time.Unix(0, created).UTC()
	t.ExpiresAt = time.Unix(0, expires).UTC()
	if s.auditKeyring != nil {
		secret, ok := s.auditKeyring.lookup(keyID)
		if !ok || !hmac.Equal([]byte(mac), []byte(joinTokenMAC(secret, t))) {
			slog.Warn("storage: refusing a stored join token whose MAC does not verify", "id", id, "key_id", keyID)
			return JoinToken{}, ErrJoinTokenInvalid
		}
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM join_tokens WHERE id = ?`), id)
	if err != nil {
		return JoinToken{}, fmt.Errorf("delete join token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return JoinToken{}, ErrJoinTokenInvalid
	}
	if err := tx.Commit(); err != nil {
		return JoinToken{}, fmt.Errorf("commit: %w", err)
	}
	if !now.Before(t.ExpiresAt) {
		return JoinToken{}, ErrJoinTokenInvalid
	}
	return t, nil
}
