package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

type replayFixture struct {
	path, keyFile, server string
	store                 *storage.Store
	raw                   *sql.DB
}

// newReplayFixture serves a store through the API, creates domains
// through it, and returns the seq of each write's audit row.
func newReplayFixture(t *testing.T, keyed bool) (*replayFixture, []int64) {
	t.Helper()
	dir := t.TempDir()
	f := &replayFixture{path: filepath.Join(dir, "omega.db")}
	store, err := storage.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	if keyed {
		f.keyFile = filepath.Join(dir, "keyring.json")
		secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
		if err := os.WriteFile(f.keyFile, []byte(`{"active_key_id":"k1","keys":[{"id":"k1","secret":"`+secret+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		kr, err := storage.LoadAuditKeyring(f.keyFile)
		if err != nil {
			t.Fatal(err)
		}
		store.UseAuditKeyring(kr)
	}
	ca, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(store, ca, policy.New()).Handler())
	t.Cleanup(srv.Close)
	f.server = srv.URL
	if f.raw, err = sql.Open("sqlite", f.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.raw.Close() })

	var seqs []int64
	for _, w := range []struct{ method, path, body string }{
		{"POST", "/v1/domains", `{"name":"media","admins":["spiffe://omega.local/alice"]}`},
		{"POST", "/v1/domains/media/admins", `{"principal":"spiffe://omega.local/bob"}`},
		{"POST", "/v1/domains", `{"name":"sports"}`},
		{"DELETE", "/v1/domains/sports", ""},
	} {
		req, _ := http.NewRequest(w.method, f.server+w.path, bytes.NewBufferString(w.body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d", w.method, w.path, resp.StatusCode)
		}
		var seq int64
		if err := f.raw.QueryRow(`SELECT MAX(seq) FROM audit_log`).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, seq)
	}
	return f, seqs
}

func (f *replayFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.raw.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

type replayOut struct {
	AsOf        replayAsOf        `json:"as_of"`
	FirstBadSeq int64             `json:"first_bad_seq"`
	Items       []json.RawMessage `json:"items"`
}

// unkeyedHash is the hash an unkeyed row with ev's fields and prev
// stores, as someone rewriting the database would compute it.
func unkeyedHash(ev storage.AuditEvent, prev string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%d|%s|%s|%s|%s|", ev.Seq, ev.Ts.UnixNano(), ev.Kind, ev.Actor, ev.Subject, ev.Decision)
	h.Write(ev.Payload)
	h.Write([]byte("|" + prev))
	return hex.EncodeToString(h.Sum(nil))
}

func (o replayOut) names(t *testing.T) []string {
	t.Helper()
	out := []string{}
	for _, it := range o.Items {
		var d storage.Domain
		if err := json.Unmarshal(it, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d.Name+"="+strings.Join(d.Admins, ","))
	}
	return out
}

func TestAuditReplay(t *testing.T) {
	const (
		alice = "spiffe://omega.local/alice"
		bob   = "spiffe://omega.local/bob"
	)
	for _, mode := range []string{"server", "db"} {
		t.Run(mode, func(t *testing.T) {
			run := func(t *testing.T, f *replayFixture, args ...string) (replayOut, error) {
				t.Helper()
				if mode == "server" {
					args = append(args, "--server="+f.server)
				} else {
					args = append(args, "--db="+f.path)
				}
				out, err := runCmd(t, newAuditCommand(), append([]string{"replay"}, args...)...)
				var res replayOut
				if err == nil {
					// A warning about a later break goes to stderr, which runCmd
					// captures in the same buffer, ahead of the JSON.
					if jerr := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &res); jerr != nil {
						t.Fatalf("output is not JSON: %v\n%s", jerr, out)
					}
				}
				return res, err
			}

			t.Run("whole chain matches the live list", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				res, err := run(t, f, "domains")
				if err != nil {
					t.Fatal(err)
				}
				live, err := f.store.ListDomains(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				var got []storage.Domain
				for _, it := range res.Items {
					var d storage.Domain
					_ = json.Unmarshal(it, &d)
					got = append(got, d)
				}
				if !reflect.DeepEqual(got, live) {
					t.Fatalf("replayed %+v, live %+v", got, live)
				}
				if res.AsOf.Seq != seqs[3] {
					t.Errorf("as_of %+v, want seq %d", res.AsOf, seqs[3])
				}
			})

			t.Run("as of a seq and a time", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				for i, want := range [][]string{
					{"media=" + alice},
					{"media=" + alice + "," + bob},
					{"media=" + alice + "," + bob, "sports="},
					{"media=" + alice + "," + bob},
				} {
					res, err := run(t, f, "domains", "--at="+strconv.FormatInt(seqs[i], 10))
					if err != nil {
						t.Fatal(err)
					}
					if got := res.names(t); !reflect.DeepEqual(got, want) {
						t.Errorf("--at %d: %v, want %v", seqs[i], got, want)
					}
					// The same point named by its time.
					res, err = run(t, f, "domains", "--at="+res.AsOf.Ts.Format(time.RFC3339Nano))
					if err != nil {
						t.Fatal(err)
					}
					if got := res.names(t); !reflect.DeepEqual(got, want) || res.AsOf.Seq != seqs[i] {
						t.Errorf("--at its time: %v as of %d, want %v as of %d", got, res.AsOf.Seq, want, seqs[i])
					}
				}
				res, err := run(t, f, "domains", "--at=0")
				if err != nil || len(res.Items) != 0 || res.AsOf.Seq != 0 || res.AsOf.Hash != auditGenesis {
					t.Fatalf("--at 0: %+v err=%v", res, err)
				}
				res, err = run(t, f, "domains", "--at=2000-01-01T00:00:00Z")
				if err != nil || len(res.Items) != 0 {
					t.Fatalf("--at before the first row: %+v err=%v", res, err)
				}
			})

			t.Run("refuses a break in the rows it replays", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				f.exec(t, `UPDATE audit_log SET payload = '{"name":"media","admins":["spiffe://omega.local/mallory"]}' WHERE seq = ?`, seqs[0])
				for _, at := range []string{"", strconv.FormatInt(seqs[0], 10)} {
					args := []string{"domains"}
					if at != "" {
						args = append(args, "--at="+at)
					}
					_, err := run(t, f, args...)
					if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("broken at seq %d", seqs[0])) {
						t.Fatalf("--at %q: err=%v", at, err)
					}
				}
			})

			t.Run("accepts a break after keyed rows", func(t *testing.T) {
				f, seqs := newReplayFixture(t, true)
				f.exec(t, `UPDATE audit_log SET subject = 'x' WHERE seq = ?`, seqs[3])
				args := []string{"domains", "--at=" + strconv.FormatInt(seqs[1], 10)}
				if mode == "db" {
					args = append(args, "--audit-hmac-key-file="+f.keyFile)
				}
				res, err := run(t, f, args...)
				if err != nil || len(res.Items) != 1 || res.FirstBadSeq != seqs[3] {
					t.Fatalf("res=%+v err=%v", res, err)
				}
			})

			t.Run("refuses a break after unkeyed rows", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				f.exec(t, `UPDATE audit_log SET subject = 'x' WHERE seq = ?`, seqs[3])
				_, err := run(t, f, "domains", "--at="+strconv.FormatInt(seqs[1], 10))
				if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("broken at seq %d", seqs[3])) {
					t.Fatalf("err=%v", err)
				}
			})

			// Unkeyed rows rewritten with their hashes up to a row the
			// rewrite stops at: the break shows only where it stopped.
			t.Run("refuses rows rewritten up to a later break", func(t *testing.T) {
				for _, patchNext := range []bool{false, true} {
					f, seqs := newReplayFixture(t, false)
					evs, err := f.store.ListAudit(context.Background(), 0, 10)
					if err != nil {
						t.Fatal(err)
					}
					e1, e2 := evs[0], evs[1]
					e1.Payload = json.RawMessage(`{"name":"media","admins":["spiffe://omega.local/mallory"]}`)
					h1 := unkeyedHash(e1, e1.PrevHash)
					f.exec(t, `UPDATE audit_log SET payload = ?, hash = ? WHERE seq = ?`, string(e1.Payload), h1, e1.Seq)
					if patchNext {
						// Row 2 points at the new hash but keeps its own,
						// so it breaks with reason "hash".
						f.exec(t, `UPDATE audit_log SET prev_hash = ? WHERE seq = ?`, h1, e2.Seq)
					} else {
						// Rows 1 and 2 both rewritten; row 3 breaks.
						f.exec(t, `UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?`, h1, unkeyedHash(e2, h1), e2.Seq)
					}
					_, err = run(t, f, "domains", "--at="+strconv.FormatInt(seqs[0], 10))
					if err == nil || !strings.Contains(err.Error(), "broken at seq") {
						t.Fatalf("patchNext=%v: err=%v", patchNext, err)
					}
				}
			})

			t.Run("refuses a last row rewritten with its hash", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				// An unkeyed row can be rewritten with a matching hash; only
				// the next row's prev_hash then shows it.
				evs, err := f.store.ListAudit(context.Background(), 0, 10)
				if err != nil {
					t.Fatal(err)
				}
				ev := evs[0]
				ev.Payload = json.RawMessage(`{"name":"media","admins":["spiffe://omega.local/mallory"]}`)
				f.exec(t, `UPDATE audit_log SET payload = ?, hash = ? WHERE seq = ?`, string(ev.Payload), unkeyedHash(ev, ev.PrevHash), ev.Seq)
				_, err = run(t, f, "domains", "--at="+strconv.FormatInt(seqs[0], 10))
				if err == nil || !strings.Contains(err.Error(), "prev_hash") {
					t.Fatalf("err=%v", err)
				}
			})

			t.Run("refuses rows that do not chain", func(t *testing.T) {
				f, seqs := newReplayFixture(t, false)
				f.exec(t, `DELETE FROM audit_log WHERE seq = ?`, seqs[1])
				_, err := run(t, f, "domains")
				if err == nil || !strings.Contains(err.Error(), "does not chain") {
					t.Fatalf("err=%v", err)
				}
			})

			t.Run("keyed chain", func(t *testing.T) {
				f, _ := newReplayFixture(t, true)
				_, err := run(t, f, "domains")
				if mode == "server" {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "--audit-hmac-key-file") {
					t.Fatalf("without keyring: %v", err)
				}
				if _, err := run(t, f, "domains", "--audit-hmac-key-file="+f.keyFile); err != nil {
					t.Fatalf("with keyring: %v", err)
				}
			})

			t.Run("bad arguments", func(t *testing.T) {
				f, _ := newReplayFixture(t, false)
				for _, args := range [][]string{
					{"groups"},
					{"domains", "--at=999"},
					{"domains", "--at=-1"},
					{"domains", "--at=yesterday"},
					{},
				} {
					if _, err := run(t, f, args...); err == nil {
						t.Errorf("%v: no error", args)
					}
				}
			})
		})
	}
}

func TestAuditReplayPolicies(t *testing.T) {
	f, _ := newReplayFixture(t, false)
	ctx := context.Background()
	write := func(id, kind, text string) {
		t.Helper()
		_, _, err := f.store.ChangePolicy(ctx, id, func(cur *storage.Policy) (*storage.Policy, storage.AuditEvent, error) {
			payload := map[string]any{"id": id, "new_digest": "", "version": 1}
			var next *storage.Policy
			if kind != "policy.delete" {
				next = &storage.Policy{Text: text, UpdatedBy: "spiffe://omega.local/root"}
				payload["new_digest"] = storage.PolicyDigest(text)
			}
			if cur != nil {
				payload["version"] = cur.Version + 1
			}
			raw, _ := json.Marshal(payload)
			return next, storage.AuditEvent{Kind: kind, Actor: "spiffe://omega.local/root", Subject: id, Decision: "ok", Payload: raw}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	write("a", "policy.create", "permit (principal, action, resource);")
	write("b", "policy.create", "forbid (principal, action, resource);")
	write("a", "policy.update", "// v2\npermit (principal, action, resource);")
	write("b", "policy.delete", "")

	out, err := runCmd(t, newAuditCommand(), "replay", "policies", "--db="+f.path)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Items []api.PolicyView `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	p, err := f.store.GetPolicy(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	want := []api.PolicyView{{ID: "a", Source: api.PolicySourceAPI, Digest: p.Digest, Version: 2, ETag: p.ETag(),
		CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, UpdatedBy: p.UpdatedBy, UpdatedAt: p.UpdatedAt}}
	if !reflect.DeepEqual(res.Items, want) {
		t.Fatalf("replayed %+v\nwant %+v", res.Items, want)
	}
}

type fakeAuditSource struct{ rows []storage.AuditEvent }

func (f fakeAuditSource) list(_ context.Context, since int64) ([]storage.AuditEvent, error) {
	var out []storage.AuditEvent
	for _, ev := range f.rows {
		if ev.Seq > since && len(out) < auditPage {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (fakeAuditSource) verify(context.Context, storage.AuditAnchor) (*auditVerifyResult, error) {
	return &auditVerifyResult{Valid: true}, nil
}

// The read keeps only the replayed kind's rows, across pages, while it
// checks the linkage of all of them.
func TestReadAuditPrefixKeepsOnlyReplayedRows(t *testing.T) {
	var rows []storage.AuditEvent
	prev := auditGenesis
	for i := int64(1); i <= 2*auditPage+5; i++ {
		kind := "access.evaluate"
		if i%500 == 0 {
			kind = "domain.create"
		}
		ev := storage.AuditEvent{Seq: i, Kind: kind, PrevHash: prev, Hash: "h" + strconv.FormatInt(i, 10), KeyID: "unkeyed"}
		rows = append(rows, ev)
		prev = ev.Hash
	}
	p, err := readAuditPrefix(context.Background(), fakeAuditSource{rows}, api.ReplayCut{Seq: 2*auditPage + 3}, "domain.")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.rows) != 4 || p.count != 2*auditPage+3 || p.head.Seq != 2*auditPage+3 || p.next != 2*auditPage+4 || p.keyed {
		t.Fatalf("kept %d rows, count %d, head %d, next %d, keyed %v", len(p.rows), p.count, p.head.Seq, p.next, p.keyed)
	}
	rows[1500].PrevHash = "x"
	if _, err := readAuditPrefix(context.Background(), fakeAuditSource{rows}, api.ReplayCut{Seq: 1 << 40}, "domain."); err == nil || !strings.Contains(err.Error(), "1501") {
		t.Fatalf("broken link: %v", err)
	}
}
