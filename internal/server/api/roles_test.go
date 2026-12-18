package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

// notRegistered reports whether ServeMux answered on its own because no
// pattern matched, as opposed to a handler that itself answered 404.
func notRegistered(t *testing.T, srv *httptest.Server, method, path string) bool {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusNotFound && string(body) == "404 page not found\n"
}

func TestRoleLimitsRoutes(t *testing.T) {
	type route struct{ method, path string }
	shared := []route{
		{"GET", "/healthz"},
		{"GET", "/v1/leader"},
		{"GET", "/v1/audit"},
		{"GET", "/v1/audit/verify"},
		{"GET", "/metrics"},
	}
	policyRoutes := []route{
		{"GET", "/v1/domains"},
		{"POST", "/v1/domains"},
		{"GET", "/v1/domains/example/groups"},
		{"GET", "/scim/v2/corp/Users"},
		{"POST", "/access/v1/evaluation"},
		{"POST", "/access/v1/evaluations"},
		{"POST", "/access/v1/search/subject"},
		{"GET", "/v1/policy/bundle"},
		{"GET", "/v1/policies"},
		{"POST", "/v1/audit/decisions"},
		{"GET", "/.well-known/authzen-configuration"},
	}
	identityRoutes := []route{
		{"POST", "/v1/svid"},
		{"POST", "/v1/svid/jwt"},
		{"POST", "/v1/attest/k8s"},
		{"POST", "/v1/attest/join-token"},
		{"POST", "/v1/join-tokens"},
		{"GET", "/v1/bundle"},
		{"GET", "/v1/spiffe-bundle"},
		{"GET", "/v1/jwt/bundle"},
		{"GET", "/v1/federation/bundles"},
		{"POST", "/v1/token/exchange"},
		{"POST", "/v1/oidc/exchange"},
		{"POST", "/oauth2/token"},
		{"GET", "/.well-known/openid-configuration"},
		{"GET", "/.well-known/oauth-authorization-server"},
	}
	cases := []struct {
		role           api.Role
		policy, issuer bool
	}{
		{api.RoleAll, true, true},
		{api.RoleIdentity, false, true},
		{api.RolePolicy, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.role.String(), func(t *testing.T) {
			dir := t.TempDir()
			store, err := storage.Open(filepath.Join(dir, "omega.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ca, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
			if err != nil {
				t.Fatalf("ca: %v", err)
			}
			srv := httptest.NewServer(api.NewServer(store, ca, policy.New()).WithRole(tc.role).Handler())
			t.Cleanup(srv.Close)
			check := func(routes []route, want bool) {
				for _, r := range routes {
					if got := !notRegistered(t, srv, r.method, r.path); got != want {
						t.Errorf("%s %s: served=%v, want %v", r.method, r.path, got, want)
					}
				}
			}
			check(shared, true)
			check(policyRoutes, tc.policy)
			check(identityRoutes, tc.issuer)
		})
	}
}

// The policy role runs with no CA at all: it keeps the domain tree,
// evaluates, and names itself in AuthZEN discovery.
func TestPolicyRoleWithoutIdentitySource(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "omega.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	src, err := identity.NewTrustDomainOnlySource("omega.local", "https://pdp.example.com")
	if err != nil {
		t.Fatalf("source: %v", err)
	}
	pdp := policy.New()
	if err := pdp.LoadSources(map[string]string{"p.cedar": `permit(principal == Spiffe::"spiffe://omega.local/example/web", action, resource);`}, nil); err != nil {
		t.Fatalf("load policy: %v", err)
	}
	s := api.NewServer(store, src, pdp).WithRole(api.RolePolicy)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)

	resp, err := http.Post(srv.URL+"/v1/domains", "application/json", strings.NewReader(`{"name":"example"}`))
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create domain: status %d", resp.StatusCode)
	}
	if err := s.RefreshDirectory(context.Background()); err != nil {
		t.Fatalf("refresh directory: %v", err)
	}

	body := []byte(`{"subject":{"type":"Spiffe","id":"spiffe://omega.local/example/web"},"action":{"name":"GET"},"resource":{"type":"HttpPath","id":"/"}}`)
	resp, err = http.Post(srv.URL+"/access/v1/evaluation", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	defer resp.Body.Close()
	var out policy.EvalResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !out.Decision {
		t.Fatalf("evaluate: status %d decision %v", resp.StatusCode, out.Decision)
	}

	resp, err = http.Get(srv.URL + "/.well-known/authzen-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer resp.Body.Close()
	var doc api.AuthzenDiscoveryResponse
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc.AccessEvaluationEndpoint != "https://pdp.example.com/access/v1/evaluation" {
		t.Fatalf("discovery names %q", doc.AccessEvaluationEndpoint)
	}
}
