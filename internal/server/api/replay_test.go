package api_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/storage"
)

// replayStores yields a SQLite store, and a Postgres one in a fresh
// schema when OMEGA_TEST_POSTGRES_DSN is set.
func replayStores(t *testing.T) map[string]func(t *testing.T) *storage.Store {
	return map[string]func(t *testing.T) *storage.Store{
		"sqlite": func(t *testing.T) *storage.Store {
			s, err := storage.Open(filepath.Join(t.TempDir(), "omega.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"postgres": func(t *testing.T) *storage.Store {
			dsn := os.Getenv("OMEGA_TEST_POSTGRES_DSN")
			if dsn == "" {
				t.Skip("OMEGA_TEST_POSTGRES_DSN not set; skipping Postgres-backed test")
			}
			var buf [6]byte
			_, _ = rand.Read(buf[:])
			schema := "omega_replay_" + hex.EncodeToString(buf[:])
			admin, err := sql.Open("postgres", dsn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
				_ = admin.Close()
				t.Fatal(err)
			}
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			s, err := storage.Open(dsn + sep + "options=-c%20search_path%3D" + schema)
			t.Cleanup(func() {
				if s != nil {
					_ = s.Close()
				}
				_, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE")
				_ = admin.Close()
			})
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
}

func auditRows(t *testing.T, s *storage.Store) []storage.AuditEvent {
	t.Helper()
	var out []storage.AuditEvent
	for since := int64(0); ; {
		page, err := s.ListAudit(context.Background(), since, 1000)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out
		}
		since = page[len(page)-1].Seq
	}
}

// asJSON decodes v's JSON form, so a replayed list and a served one
// compare as the same document.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// liveItems is the "items" of a list endpoint, keeping only stored
// policies (the chain does not record --policy-dir files).
func liveItems(t *testing.T, c *http.Client, u string) any {
	t.Helper()
	code, body := call(t, c, "GET", u, nil)
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", u, code, body)
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	items := []any{}
	for _, it := range page.Items {
		if src, ok := it["source"]; ok && src != api.PolicySourceAPI {
			continue
		}
		items = append(items, it)
	}
	return items
}

// Replaying the whole chain after every write gives what the list APIs
// serve at that moment, through creates, updates, deletes, re-creates,
// no-op grants and changes reverted because their audit row failed.
func TestReplayMatchesLiveState(t *testing.T) {
	for name, open := range replayStores(t) {
		t.Run(name, func(t *testing.T) {
			env := newDomainEnvOn(t, open(t), filePolicy, nil)
			root := env.as(t, rootAdmin)
			dom, pol := env.srv.URL+"/v1/domains", env.srv.URL+"/v1/policies"
			ifAny := map[string]string{"If-Match": "*"}

			steps := []struct {
				name, method, url string
				body              any
				header            map[string]string
				fail              string
				want              int
			}{
				{"create media", "POST", dom, storage.Domain{Name: "media", Description: "news and video", Admins: []string{alice}}, nil, "", http.StatusCreated},
				{"create a child", "POST", dom, storage.Domain{Name: "media.news"}, nil, "", http.StatusCreated},
				{"create sports", "POST", dom, storage.Domain{Name: "sports"}, nil, "", http.StatusCreated},
				// A locale collation orders "media.news" before "media-tv";
				// bytes, the other way round.
				{"create a name with punctuation", "POST", dom, storage.Domain{Name: "media-tv"}, nil, "", http.StatusCreated},
				{"create with a time in another zone", "POST", dom, storage.Domain{Name: "travel", CreatedAt: time.Date(2026, 1, 1, 9, 0, 0, 5, time.FixedZone("", 9*3600))}, nil, "", http.StatusCreated},
				{"grant bob", "POST", dom + "/media/admins", api.DomainAdminRequest{Principal: bob}, nil, "", http.StatusOK},
				{"grant alice again", "POST", dom + "/media/admins", api.DomainAdminRequest{Principal: alice}, nil, "", http.StatusOK},
				{"revoke alice", "DELETE", dom + "/media/admins?principal=" + alice, nil, nil, "", http.StatusOK},
				{"delete sports", "DELETE", dom + "/sports", nil, nil, "", http.StatusNoContent},
				{"re-create sports", "POST", dom, storage.Domain{Name: "sports", Description: "again", Admins: []string{bob, alice}}, nil, "", http.StatusCreated},
				{"unrecorded create", "POST", dom, storage.Domain{Name: "weather"}, nil, "domain.create", http.StatusInternalServerError},
				{"unrecorded grant", "POST", dom + "/media/admins", api.DomainAdminRequest{Principal: alice}, nil, "domain.admin.add", http.StatusInternalServerError},
				{"unrecorded grant of an admin", "POST", dom + "/media/admins", api.DomainAdminRequest{Principal: bob}, nil, "domain.admin.add", http.StatusInternalServerError},
				{"unrecorded revoke", "DELETE", dom + "/media/admins?principal=" + bob, nil, nil, "domain.admin.remove", http.StatusInternalServerError},
				{"unrecorded delete", "DELETE", dom + "/media.news", nil, nil, "domain.delete", http.StatusInternalServerError},
				{"create a policy", "POST", pol, api.PolicyRequest{ID: "alice-read", Text: alicePermit}, nil, "", http.StatusCreated},
				{"create another", "POST", pol, api.PolicyRequest{ID: "bob-read", Text: strings.ReplaceAll(alicePermit, alice, bob)}, nil, "", http.StatusCreated},
				{"update it", "PUT", pol + "/alice-read", api.PolicyRequest{Text: "// v2\n" + alicePermit}, ifAny, "", http.StatusOK},
				{"update it again", "PUT", pol + "/alice-read", api.PolicyRequest{Text: "// v3\n" + alicePermit}, ifAny, "", http.StatusOK},
				{"delete the other", "DELETE", pol + "/bob-read", nil, ifAny, "", http.StatusNoContent},
				{"re-create it", "POST", pol, api.PolicyRequest{ID: "bob-read", Text: alicePermit}, nil, "", http.StatusCreated},
				{"unrecorded policy create", "POST", pol, api.PolicyRequest{ID: "never", Text: alicePermit}, nil, "policy.create", http.StatusInternalServerError},
			}
			for _, st := range steps {
				if st.fail != "" {
					// Only the change row fails, so the handler's
					// "reverted" row lands in the chain.
					env.api.FailAuditOkForTest(st.fail)
				}
				code, _, body := callH(t, root, st.method, st.url, st.body, st.header)
				env.api.FailAuditForTest("")
				if code != st.want {
					t.Fatalf("%s: %d %s, want %d", st.name, code, body, st.want)
				}
				rows := auditRows(t, env.store)
				domains, err := api.ReplayDomains(rows)
				if err != nil {
					t.Fatalf("%s: replay domains: %v", st.name, err)
				}
				if got, want := asJSON(t, domains), liveItems(t, root, dom); !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: replayed domains\n%v\nlive\n%v", st.name, got, want)
				}
				policies, err := api.ReplayPolicies(rows)
				if err != nil {
					t.Fatalf("%s: replay policies: %v", st.name, err)
				}
				if got, want := asJSON(t, policies), liveItems(t, root, pol); !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: replayed policies\n%v\nlive\n%v", st.name, got, want)
				}
			}
			reverted := 0
			for _, ev := range auditRows(t, env.store) {
				if ev.Decision == "reverted" {
					reverted++
				}
			}
			// The create, the new grant, the revoke and the delete. The
			// grant of an existing admin changed nothing and leaves none.
			if reverted != 4 {
				t.Fatalf("%d reverted rows in the chain, want 4", reverted)
			}
		})
	}
}

// A replay up to an earlier row gives the state as it was then.
func TestReplayAsOfAnEarlierRow(t *testing.T) {
	env := newDomainEnv(t, "")
	root := env.as(t, rootAdmin)
	dom := env.srv.URL + "/v1/domains"
	if code, body := call(t, root, "POST", dom, storage.Domain{Name: "media", Admins: []string{alice}}); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	before := liveItems(t, root, dom)
	cut := auditRows(t, env.store)
	head := cut[len(cut)-1]
	if code, body := call(t, root, "DELETE", dom+"/media", nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, body)
	}
	rows := auditRows(t, env.store)
	for _, c := range []api.ReplayCut{{Seq: head.Seq}, {At: head.Ts}} {
		var upTo []storage.AuditEvent
		for _, ev := range rows {
			if !c.Includes(ev) {
				break
			}
			upTo = append(upTo, ev)
		}
		got, err := api.ReplayDomains(upTo)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(asJSON(t, got), before) {
			t.Fatalf("cut %+v: %v, want %v", c, asJSON(t, got), before)
		}
	}
	if got, _ := api.ReplayDomains(rows); len(got) != 0 {
		t.Fatalf("after the delete: %+v", got)
	}
	if got, _ := api.ReplayDomains(nil); len(got) != 0 {
		t.Fatalf("before the first row: %+v", got)
	}
}

// Rows that contradict the replayed state, or carry a payload the
// handlers never write, are reported with their seq.
func TestReplayRefusesRowsItCannotApply(t *testing.T) {
	ev := func(seq int64, kind, subject, payload string) storage.AuditEvent {
		return storage.AuditEvent{Seq: seq, Kind: kind, Subject: subject, Decision: "ok", Payload: json.RawMessage(payload)}
	}
	for _, tc := range []struct {
		name string
		rows []storage.AuditEvent
		f    func([]storage.AuditEvent) (any, error)
	}{
		{"domain payload", []storage.AuditEvent{ev(1, "domain.create", "a", `[]`)}, domains},
		{"subject mismatch", []storage.AuditEvent{ev(1, "domain.create", "a", `{"name":"b"}`)}, domains},
		{"no principal", []storage.AuditEvent{ev(1, "domain.create", "a", `{"name":"a"}`), ev(2, "domain.admin.add", "a", `{}`)}, domains},
		{"grant on a missing domain", []storage.AuditEvent{ev(1, "domain.admin.add", "a", `{"principal":"spiffe://x/y"}`)}, domains},
		{"policy payload", []storage.AuditEvent{ev(1, "policy.create", "p", `"x"`)}, policies},
		{"update of a missing policy", []storage.AuditEvent{ev(1, "policy.update", "p", `{"new_digest":"d","version":2}`)}, policies},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.f(tc.rows); err == nil || !strings.Contains(err.Error(), "audit row") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func domains(rows []storage.AuditEvent) (any, error)  { return api.ReplayDomains(rows) }
func policies(rows []storage.AuditEvent) (any, error) { return api.ReplayPolicies(rows) }

// A change row whose append reported an error may still have committed;
// the handler then undid the change and wrote a "reverted" row. Replay
// undoes exactly what that change row did, and nothing when it did
// nothing.
func TestReplayUndoesRevertedRows(t *testing.T) {
	media := `{"name":"media","admins":["` + alice + `"],"created_at":"2026-12-01T00:00:00Z"}`
	grant := func(p string) string { return `{"principal":"` + p + `"}` }
	row := func(kind, subject, decision, payload string) storage.AuditEvent {
		return storage.AuditEvent{Kind: kind, Subject: subject, Decision: decision, Payload: json.RawMessage(payload)}
	}
	rows := []storage.AuditEvent{
		row("domain.create", "media", "ok", media),
		row("domain.delete", "media", "ok", media),
		row("domain.delete", "media", "reverted", media),
		row("domain.admin.add", "media", "ok", grant(bob)),
		row("domain.admin.add", "media", "ok", grant(alice)),
		row("domain.admin.add", "media", "reverted", grant(bob)),
		row("domain.admin.add", "media", "reverted", grant(alice)),
		row("domain.admin.remove", "media", "ok", grant(alice)),
		row("domain.admin.remove", "media", "reverted", grant(alice)),
		row("domain.create", "sports", "ok", `{"name":"sports"}`),
		row("domain.create", "sports", "reverted", `{"name":"sports"}`),
		row("domain.create", "weather", "reverted", `{"name":"weather"}`),
		row("domain.create", "media", "deny", `{"reason":"x"}`),
	}
	for i := range rows {
		rows[i].Seq = int64(i + 1)
	}
	got, err := api.ReplayDomains(rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "media" || !reflect.DeepEqual(got[0].Admins, []string{alice}) {
		t.Fatalf("got %+v, want media administered by alice alone", got)
	}
}
