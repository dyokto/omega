package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// OpenReadOnly reads the chain over Postgres, and its sessions refuse a
// write made outside a transaction even when the role could write.
func TestPostgresOpenReadOnly(t *testing.T) {
	dsn := os.Getenv("OMEGA_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("OMEGA_TEST_POSTGRES_DSN not set; skipping Postgres-backed test")
	}
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	schema := "omega_test_" + hex.EncodeToString(buf[:])
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	ctx := context.Background()
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	scoped := dsn + sep + "options=-c%20search_path%3D" + schema
	rw, err := Open(scoped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rw.Close() })
	if _, err := rw.AppendAudit(ctx, AuditEvent{Kind: "k"}); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(scoped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	if res, err := ro.VerifyAudit(ctx, nil); err != nil || !res.Valid || res.Count != 1 {
		t.Fatalf("verify read-only: %+v err=%v", res, err)
	}
	if _, err := ro.db.ExecContext(ctx, `DELETE FROM audit_log`); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("write through a read-only session: %v", err)
	}
}
