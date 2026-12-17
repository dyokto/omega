package cli

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

// auditFixture is a database with six audit rows, served by a control
// plane, and a raw handle to tamper with it behind the store's back.
type auditFixture struct {
	path, keyFile, server string
	raw                   *sql.DB
}

func newAuditFixture(t *testing.T, keyed bool) *auditFixture {
	t.Helper()
	dir := t.TempDir()
	f := &auditFixture{path: filepath.Join(dir, "omega.db")}
	store, err := storage.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if keyed {
		f.keyFile = filepath.Join(dir, "keyring.json")
		secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
		body := `{"active_key_id":"k1","keys":[{"id":"k1","secret":"` + secret + `"}]}`
		if err := os.WriteFile(f.keyFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		kr, err := storage.LoadAuditKeyring(f.keyFile)
		if err != nil {
			t.Fatal(err)
		}
		store.UseAuditKeyring(kr)
	}
	for i := 0; i < 6; i++ {
		if _, err := store.AppendAudit(context.Background(), storage.AuditEvent{Kind: "k", Subject: "s" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(store, ca, policy.New()).Handler())
	t.Cleanup(srv.Close)
	f.server = srv.URL
	f.raw, err = sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.raw.Close() })
	return f
}

func (f *auditFixture) exec(t *testing.T, q string) {
	t.Helper()
	if _, err := f.raw.Exec(q); err != nil {
		t.Fatal(err)
	}
}

func (f *auditFixture) hash(t *testing.T, seq int64) string {
	t.Helper()
	var h string
	if err := f.raw.QueryRow(`SELECT hash FROM audit_log WHERE seq = ?`, seq).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

func exitCode(err error) int {
	var ee *ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.Code
	}
	return 1
}

func TestAuditVerify(t *testing.T) {
	for _, mode := range []string{"server", "db"} {
		t.Run(mode, func(t *testing.T) {
			run := func(t *testing.T, f *auditFixture, args ...string) (auditVerifyResult, int, error) {
				t.Helper()
				if mode == "server" {
					args = append(args, "--server="+f.server)
				} else {
					args = append(args, "--db="+f.path)
				}
				out, err := runCmd(t, newAuditCommand(), append([]string{"verify"}, args...)...)
				var res auditVerifyResult
				if out != "" {
					if jerr := json.Unmarshal([]byte(out), &res); jerr != nil {
						t.Fatalf("output is not the JSON result: %v\n%s", jerr, out)
					}
				}
				return res, exitCode(err), err
			}

			t.Run("clean", func(t *testing.T) {
				f := newAuditFixture(t, false)
				res, code, err := run(t, f)
				if code != 0 || !res.Valid || res.Count != 6 {
					t.Fatalf("code=%d res=%+v err=%v", code, res, err)
				}
				// The head it prints is a checkpoint for the next run.
				_, code, err = run(t, f, "--expected-head="+res.HeadHash, "--expected-count=6")
				if code != 0 {
					t.Fatalf("anchored clean: code=%d err=%v", code, err)
				}
			})

			t.Run("edited row", func(t *testing.T) {
				f := newAuditFixture(t, false)
				f.exec(t, `UPDATE audit_log SET subject = 'x' WHERE seq = 3`)
				res, code, err := run(t, f)
				if code != auditExitBroken || res.FirstBadSeq != 3 || res.Reason != storage.AuditBreakHash {
					t.Fatalf("code=%d res=%+v err=%v", code, res, err)
				}
				if len(res.Rows) != 2 || res.Rows[0].Seq != 2 || res.Rows[1].Seq != 3 || res.Rows[1].Subject != "x" {
					t.Fatalf("rows at the break: %+v", res.Rows)
				}
				if !strings.Contains(err.Error(), "seq 3") {
					t.Errorf("message: %v", err)
				}
				// Resuming after the reported row verifies the rest.
				res, code, err = run(t, f, "--from-seq=3", "--from-hash="+f.hash(t, 3))
				if code != 0 || res.Count != 3 || res.FromSeq != 3 {
					t.Fatalf("resume: code=%d res=%+v err=%v", code, res, err)
				}
			})

			t.Run("deleted row", func(t *testing.T) {
				f := newAuditFixture(t, false)
				f.exec(t, `DELETE FROM audit_log WHERE seq = 3`)
				res, code, _ := run(t, f)
				if code != auditExitBroken || res.FirstBadSeq != 4 || res.Reason != storage.AuditBreakPrevHash {
					t.Fatalf("code=%d res=%+v", code, res)
				}
				// Row 3 is gone, so only the reported row comes back.
				if len(res.Rows) != 1 || res.Rows[0].Seq != 4 {
					t.Fatalf("rows at the break: %+v", res.Rows)
				}
			})

			t.Run("truncated", func(t *testing.T) {
				f := newAuditFixture(t, false)
				head := f.hash(t, 6)
				f.exec(t, `DELETE FROM audit_log WHERE seq = 6`)
				res, code, _ := run(t, f, "--expected-head="+head, "--expected-count=6")
				if code != auditExitBroken || !res.Truncated {
					t.Fatalf("code=%d res=%+v", code, res)
				}
			})

			t.Run("keyed", func(t *testing.T) {
				f := newAuditFixture(t, true)
				if mode == "server" {
					if _, code, err := run(t, f); code != 0 {
						t.Fatalf("code=%d err=%v", code, err)
					}
					return
				}
				// Without the keyring the walk cannot check a keyed row.
				_, code, err := run(t, f)
				if code != auditExitNotVerified || !strings.Contains(err.Error(), "--audit-hmac-key-file") {
					t.Fatalf("without keyring: code=%d err=%v", code, err)
				}
				if _, code, err := run(t, f, "--audit-hmac-key-file="+f.keyFile); code != 0 {
					t.Fatalf("with keyring: code=%d err=%v", code, err)
				}
				f.exec(t, `UPDATE audit_log SET key_id = 'unkeyed' WHERE seq = 2`)
				res, code, _ := run(t, f, "--audit-hmac-key-file="+f.keyFile)
				if code != auditExitBroken || res.Reason != storage.AuditBreakDowngrade {
					t.Fatalf("downgrade: code=%d res=%+v", code, res)
				}
			})

			t.Run("not verified", func(t *testing.T) {
				f := newAuditFixture(t, false)
				for _, args := range [][]string{
					{"--expected-head=abc"},
					{"--expected-count=3"},
					{"--from-seq=3"},
					{"--from-hash=abc"},
					{"--from-seq=-1", "--from-hash=abc"},
					{"--no-such-flag"},
					{"extra-arg"},
				} {
					if _, code, err := run(t, f, args...); code != auditExitNotVerified {
						t.Errorf("%v: code=%d err=%v", args, code, err)
					}
				}
			})
		})
	}
}

func TestAuditVerifyFlagConflictsAndErrors(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"verify", "--db=" + filepath.Join(dir, "missing.db")},
		{"verify", "--db=" + filepath.Join(dir, "x.db"), "--server=http://127.0.0.1:1"},
		{"verify", "--audit-hmac-key-file=" + filepath.Join(dir, "k.json")},
		{"verify", "--server=http://127.0.0.1:1"},
	} {
		_, err := runCmd(t, newAuditCommand(), args...)
		if exitCode(err) != auditExitNotVerified {
			t.Errorf("%v: err=%v, want exit %d", args, err, auditExitNotVerified)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); !os.IsNotExist(err) {
		t.Errorf("--db created the missing database: %v", err)
	}
}
