package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

const joinNode = "spiffe://omega.local/nodes/n1"

func newCSRPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// newJoinTokenServer is an open (no --require-auth) server, with the
// api.Server returned so a test can inject audit faults.
func newJoinTokenServer(t *testing.T) (*httptest.Server, *api.Server, *storage.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "omega.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ca, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
	if err != nil {
		t.Fatal(err)
	}
	s := api.NewServer(store, ca, policy.New())
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, s, store
}

func createJoinToken(t *testing.T, c *http.Client, base string, req api.CreateJoinTokenRequest) api.CreateJoinTokenResponse {
	t.Helper()
	code, body := call(t, c, "POST", base+"/v1/join-tokens", req)
	if code != http.StatusCreated {
		t.Fatalf("create join token: %d %s", code, body)
	}
	var out api.CreateJoinTokenResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func auditDecisions(t *testing.T, store *storage.Store, kind string) []string {
	t.Helper()
	events, err := store.ListAudit(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev.Decision)
		}
	}
	return out
}

func TestJoinTokenIssuesOnceForItsSPIFFEID(t *testing.T) {
	srv, _, store := newJoinTokenServer(t)
	c := srv.Client()
	tok := createJoinToken(t, c, srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	if tok.Token == "" || tok.SPIFFEID != joinNode || tok.ID != storage.JoinTokenID(tok.Token) {
		t.Fatalf("created %+v", tok)
	}
	if ttl := time.Until(tok.ExpiresAt); ttl <= api.DefaultJoinTokenTTL-time.Minute || ttl > api.DefaultJoinTokenTTL {
		t.Fatalf("default ttl: expires in %s", ttl)
	}

	code, body := call(t, c, "POST", srv.URL+"/v1/attest/join-token", api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)})
	if code != http.StatusOK {
		t.Fatalf("attest: %d %s", code, body)
	}
	var out api.JoinTokenAttestResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out.SVID))
	if block == nil {
		t.Fatalf("svid is not PEM: %q", out.SVID)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if out.SPIFFEID != joinNode || len(cert.URIs) != 1 || cert.URIs[0].String() != joinNode || out.Bundle == "" {
		t.Fatalf("issued %s for %v", out.SPIFFEID, cert.URIs)
	}

	// Single use.
	if code, body := call(t, c, "POST", srv.URL+"/v1/attest/join-token", api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)}); code != http.StatusUnauthorized {
		t.Fatalf("second use: %d %s", code, body)
	}
	if got := auditDecisions(t, store, "join_token.create"); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("join_token.create audit: %v", got)
	}
	if got := auditDecisions(t, store, "attest.join_token"); len(got) != 2 || got[0] != "ok" || got[1] != "deny" {
		t.Fatalf("attest.join_token audit: %v", got)
	}
}

func TestJoinTokenCreateRejectsBadRequests(t *testing.T) {
	srv, _, _ := newJoinTokenServer(t)
	for _, tc := range []struct {
		name string
		req  api.CreateJoinTokenRequest
		msg  string
	}{
		{"no spiffe id", api.CreateJoinTokenRequest{}, ""},
		{"not a spiffe id", api.CreateJoinTokenRequest{SPIFFEID: "https://omega.local/x"}, ""},
		{"other trust domain", api.CreateJoinTokenRequest{SPIFFEID: "spiffe://other.example/nodes/n1"}, ""},
		{"negative ttl", api.CreateJoinTokenRequest{SPIFFEID: joinNode, TTLSeconds: -1}, ""},
		{"ttl over the cap", api.CreateJoinTokenRequest{SPIFFEID: joinNode, TTLSeconds: int(api.MaxJoinTokenTTL/time.Second) + 1}, "ttl_seconds must be 0 (the default, 10m0s) or between 1 and 86400"},
		{"ttl that overflows a duration", api.CreateJoinTokenRequest{SPIFFEID: joinNode, TTLSeconds: math.MaxInt64/int(time.Second) + 1}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := call(t, srv.Client(), "POST", srv.URL+"/v1/join-tokens", tc.req)
			if code != http.StatusBadRequest || !strings.Contains(string(body), tc.msg) {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
	tok := createJoinToken(t, srv.Client(), srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode, TTLSeconds: 60})
	if ttl := time.Until(tok.ExpiresAt); ttl > time.Minute || ttl < 50*time.Second {
		t.Fatalf("ttl_seconds 60: expires in %s", ttl)
	}
}

func TestJoinTokenAttestRejectsBadRequests(t *testing.T) {
	srv, _, store := newJoinTokenServer(t)
	c := srv.Client()
	tok := createJoinToken(t, c, srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	attest := func(req api.JoinTokenAttestRequest) int {
		code, _ := call(t, c, "POST", srv.URL+"/v1/attest/join-token", req)
		return code
	}
	// A bad CSR does not spend the token.
	for name, req := range map[string]api.JoinTokenAttestRequest{
		"no token":       {CSR: newCSRPEM(t)},
		"csr not PEM":    {Token: tok.Token, CSR: "nope"},
		"csr not a CSR":  {Token: tok.Token, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("x")}))},
		"no csr at all":  {Token: tok.Token},
		"unknown token":  {Token: "not-a-token", CSR: "nope"},
		"truncated body": {},
	} {
		if code := attest(req); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := attest(api.JoinTokenAttestRequest{Token: "not-a-token", CSR: newCSRPEM(t)}); code != http.StatusUnauthorized {
		t.Fatalf("unknown token: %d", code)
	}
	if code := attest(api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)}); code != http.StatusOK {
		t.Fatalf("the token must survive the bad requests: %d", code)
	}

	// An expired token is refused.
	now := time.Now().UTC()
	if _, err := store.CreateJoinToken(t.Context(), storage.JoinToken{
		ID: storage.JoinTokenID("expired"), SPIFFEID: joinNode, CreatedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute),
	}, storage.AuditEvent{Kind: "join_token.create", Decision: "ok"}); err != nil {
		t.Fatal(err)
	}
	if code := attest(api.JoinTokenAttestRequest{Token: "expired", CSR: newCSRPEM(t)}); code != http.StatusUnauthorized {
		t.Fatalf("expired: %d", code)
	}

	// A token whose identity cannot be issued is spent, and the failure
	// is recorded.
	if _, err := store.CreateJoinToken(t.Context(), storage.JoinToken{
		ID: storage.JoinTokenID("foreign"), SPIFFEID: "spiffe://other.example/n", CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}, storage.AuditEvent{Kind: "join_token.create", Decision: "ok"}); err != nil {
		t.Fatal(err)
	}
	if code := attest(api.JoinTokenAttestRequest{Token: "foreign", CSR: newCSRPEM(t)}); code != http.StatusInternalServerError {
		t.Fatalf("foreign: %d", code)
	}
	if code := attest(api.JoinTokenAttestRequest{Token: "foreign", CSR: newCSRPEM(t)}); code != http.StatusUnauthorized {
		t.Fatalf("foreign token reused: %d", code)
	}
	// The spent token's ok row commits with the delete; the failure
	// follows it. The second unknown-token refusal (the expired one) is
	// inside the first one's window and is not written.
	got := auditDecisions(t, store, "attest.join_token")
	if len(got) != 4 || got[0] != "deny" || got[1] != "ok" || got[2] != "ok" || got[3] != "error" {
		t.Fatalf("attest.join_token audit: %v", got)
	}
}

func TestJoinTokenNotCreatedWithoutAuditRow(t *testing.T) {
	srv, s, store := newJoinTokenServer(t)
	s.FailAuditForTest("join_token.create")
	if code, _ := call(t, srv.Client(), "POST", srv.URL+"/v1/join-tokens", api.CreateJoinTokenRequest{SPIFFEID: joinNode}); code != http.StatusInternalServerError {
		t.Fatalf("create with a failing audit: %d", code)
	}
	if got := auditDecisions(t, store, "join_token.create"); len(got) != 0 {
		t.Fatalf("audit: %v", got)
	}
}

func TestJoinTokenCreateNeedsRootAdminUnderRequireAuth(t *testing.T) {
	// Without --join-token-id-prefix the route is refused under
	// --require-auth, even to a root admin.
	bare := newDomainEnv(t, "")
	if code, body := call(t, bare.as(t, rootAdmin), "POST", bare.srv.URL+"/v1/join-tokens", api.CreateJoinTokenRequest{SPIFFEID: joinNode}); code != http.StatusForbidden {
		t.Fatalf("no prefix: %d %s", code, body)
	}

	const proxy = "spiffe://omega.local/nodes/ui"
	env := newDomainEnvWith(t, "", func(s *api.Server) {
		s.WithJoinTokenIDPrefixes([]string{"spiffe://omega.local/nodes/", "spiffe://omega.local/platform/"}).
			WithUIProxies(api.UIProxyConfig{Proxies: []string{proxy}})
	})
	for _, id := range []string{rootAdmin, proxy, alice} {
		if code, body := call(t, env.as(t, rootAdmin), "POST", env.srv.URL+"/v1/join-tokens", api.CreateJoinTokenRequest{SPIFFEID: id}); code != http.StatusForbidden {
			t.Fatalf("token for %s: %d %s", id, code, body)
		}
	}
	if code, body := call(t, env.as(t, bob), "POST", env.srv.URL+"/v1/join-tokens", api.CreateJoinTokenRequest{SPIFFEID: joinNode}); code != http.StatusForbidden {
		t.Fatalf("bob: %d %s", code, body)
	}
	tok := createJoinToken(t, env.as(t, rootAdmin), env.srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	// The enrolment path needs no Omega SVID; any client certificate the
	// listener accepts will do, and it does not change what is issued.
	code, body := call(t, env.as(t, bob), "POST", env.srv.URL+"/v1/attest/join-token", api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)})
	if code != http.StatusOK {
		t.Fatalf("attest: %d %s", code, body)
	}
	var out api.JoinTokenAttestResponse
	if err := json.Unmarshal(body, &out); err != nil || out.SPIFFEID != joinNode {
		t.Fatalf("issued %+v %v", out, err)
	}
	events, err := env.store.ListAudit(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var denied, created bool
	for _, ev := range events {
		if ev.Kind != "join_token.create" {
			continue
		}
		denied = denied || (ev.Decision == "deny" && ev.Actor == bob)
		created = created || (ev.Decision == "ok" && ev.Actor == rootAdmin && ev.Subject == joinNode)
	}
	if !denied || !created {
		t.Fatalf("audit: denied=%t created=%t", denied, created)
	}
}

func TestJoinTokenRedeemRechecksTheIdentity(t *testing.T) {
	srv, s, store := newJoinTokenServer(t)
	tok := createJoinToken(t, srv.Client(), srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	attest := func() int {
		code, _ := call(t, srv.Client(), "POST", srv.URL+"/v1/attest/join-token", api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)})
		return code
	}
	// The prefix changed after the token was created: refused, audited,
	// and not spent.
	s.WithJoinTokenIDPrefixes([]string{"spiffe://omega.local/other/"})
	if code := attest(); code != http.StatusForbidden {
		t.Fatalf("redeem outside the prefix: %d", code)
	}
	// An ok row that cannot be written rolls the redemption back.
	s.WithJoinTokenIDPrefixes(nil)
	s.FailAuditForTest("attest.join_token")
	if code := attest(); code != http.StatusInternalServerError {
		t.Fatalf("redeem with a failing audit: %d", code)
	}
	s.FailAuditForTest("none")
	if code := attest(); code != http.StatusOK {
		t.Fatalf("the token must be unspent: %d", code)
	}
	if got := auditDecisions(t, store, "attest.join_token"); len(got) != 2 || got[0] != "deny" || got[1] != "ok" {
		t.Fatalf("audit: %v", got)
	}
}

func TestJoinTokenUnverifiedRowAuditIsLimited(t *testing.T) {
	srv, _, store := newJoinTokenServer(t)
	tok := createJoinToken(t, srv.Client(), srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	kr, err := storage.NewAuditKeyring("k1", map[string][]byte{"k1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	// The row was written without a key; under a keyring it does not
	// verify. The first refusal is recorded; a replay of the same row
	// inside the window is limited like any other refusal.
	store.UseAuditKeyring(kr)
	for range 2 {
		if code, _ := call(t, srv.Client(), "POST", srv.URL+"/v1/attest/join-token", api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)}); code != http.StatusUnauthorized {
			t.Fatalf("unverified row: %d", code)
		}
	}
	if got := auditDecisions(t, store, "attest.join_token"); len(got) != 1 {
		t.Fatalf("audit: %v", got)
	}
}

func TestJoinTokenFollowerRefuses(t *testing.T) {
	srv, _, store := newJoinTokenServer(t)
	tok := createJoinToken(t, srv.Client(), srv.URL, api.CreateJoinTokenRequest{SPIFFEID: joinNode})
	store.SetLeaderForTest(true, false)
	defer store.SetLeaderForTest(false, false)
	for path, body := range map[string]any{
		"/v1/join-tokens":       api.CreateJoinTokenRequest{SPIFFEID: joinNode},
		"/v1/attest/join-token": api.JoinTokenAttestRequest{Token: tok.Token, CSR: newCSRPEM(t)},
	} {
		if code, _ := call(t, srv.Client(), "POST", srv.URL+path, body); code != http.StatusServiceUnavailable {
			t.Fatalf("%s on a follower: %d", path, code)
		}
	}
}
