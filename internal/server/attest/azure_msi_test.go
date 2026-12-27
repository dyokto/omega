package attest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	testTenant      = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	otherTenant     = "0b8f2a3c-0000-4000-8000-000000000001"
	testAudience    = "api://omega"
	testObjectID    = "5f1c0f3a-1111-4222-8333-944455556666"
	testMIResouceID = "/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg-web/providers/Microsoft.ManagedIdentity/userAssignedIdentities/web-id"
)

// fakeEntra serves tenant-specific v1.0 and v2.0 discovery documents
// and their JWKS, as login.microsoftonline.com does.
type fakeEntra struct {
	srv *httptest.Server

	mu       sync.Mutex
	keys     map[string]*rsa.PrivateKey
	jwksHits atomic.Int32
	downHits atomic.Int32
	moved    atomic.Bool
	down     atomic.Bool
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	f := &fakeEntra{keys: map[string]*rsa.PrivateKey{}}
	f.addKey(t, "k1")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{tenant}/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.discovery(w, r, f.v1Issuer(r.PathValue("tenant")), "/common/discovery/keys")
	})
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.discovery(w, r, f.v2Issuer(r.PathValue("tenant")), "/"+r.PathValue("tenant")+"/discovery/v2.0/keys")
	})
	jwks := func(w http.ResponseWriter, _ *http.Request) {
		if f.down.Load() {
			f.downHits.Add(1)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		f.jwksHits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		var set jose.JSONWebKeySet
		for kid, k := range f.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
		}
		_ = json.NewEncoder(w).Encode(set)
	}
	mux.HandleFunc("GET /common/discovery/keys", jwks)
	mux.HandleFunc("GET /{tenant}/discovery/v2.0/keys", jwks)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEntra) discovery(w http.ResponseWriter, _ *http.Request, issuer, jwksPath string) {
	if f.down.Load() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if f.moved.Load() {
		jwksPath = "/moved/discovery/v2.0/keys"
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": f.srv.URL + jwksPath})
}

// The real v1.0 issuer is https://sts.windows.net/{tid}/; the fake
// keeps it on a different host from v2.0 in the same way.
func (f *fakeEntra) v1Issuer(tid string) string { return "https://sts.windows.net/" + tid + "/" }
func (f *fakeEntra) v2Issuer(tid string) string { return f.srv.URL + "/" + tid + "/v2.0" }

func (f *fakeEntra) addKey(t *testing.T, kid string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.keys[kid] = k
	f.mu.Unlock()
}

func (f *fakeEntra) key(kid string) *rsa.PrivateKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[kid]
}

func signMSIToken(t *testing.T, key any, alg jose.SignatureAlgorithm, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

var msiNow = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func (f *fakeEntra) claims(tenant string) map[string]any {
	return map[string]any{
		"aud":       testAudience,
		"iss":       f.v1Issuer(tenant),
		"iat":       msiNow.Add(-5 * time.Minute).Unix(),
		"nbf":       msiNow.Add(-5 * time.Minute).Unix(),
		"exp":       msiNow.Add(time.Hour).Unix(),
		"tid":       tenant,
		"oid":       testObjectID,
		"sub":       testObjectID,
		"appid":     "aaaaaaaa-0000-0000-0000-000000000001",
		"idtyp":     "app",
		"ver":       "1.0",
		"xms_mirid": testMIResouceID,
	}
}

func newTestMSIAttestor(t *testing.T, f *fakeEntra, tenants ...string) *AzureMSIAttestor {
	t.Helper()
	if len(tenants) == 0 {
		tenants = []string{testTenant}
	}
	a, err := NewAzureMSIAttestor(AzureMSIConfig{
		Tenants:    tenants,
		Audiences:  []string{testAudience},
		Authority:  f.srv.URL,
		HTTPClient: f.srv.Client(),
		Now:        func() time.Time { return msiNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAzureMSIAttest(t *testing.T) {
	f := newFakeEntra(t)
	k1 := f.key("k1")
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	with := func(edit func(map[string]any)) map[string]any {
		c := f.claims(testTenant)
		edit(c)
		return c
	}
	cases := []struct {
		name    string
		token   string
		wantErr string
		// signed: the signature verified, so the error is not
		// ErrMSITokenUntrusted and the claims come back with it.
		signed bool
	}{
		{name: "v1.0 token", token: signMSIToken(t, k1, jose.RS256, "k1", f.claims(testTenant))},
		{name: "v2.0 token", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["iss"] = f.v2Issuer(testTenant); c["ver"] = "2.0" }))},
		{name: "audience in a list", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["aud"] = []string{"other", testAudience} }))},
		{name: "no idtyp", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { delete(c, "idtyp") }))},
		{name: "within leeway after exp", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["exp"] = msiNow.Add(-30 * time.Second).Unix() }))},
		{name: "wrong audience", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["aud"] = "https://management.azure.com/" })), wantErr: "aud", signed: true},
		{name: "expired", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["exp"] = msiNow.Add(-2 * time.Minute).Unix() })), wantErr: "expired", signed: true},
		{name: "not yet valid", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["nbf"] = msiNow.Add(10 * time.Minute).Unix() })), wantErr: "nbf", signed: true},
		{name: "no exp", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { delete(c, "exp") })), wantErr: "no exp", signed: true},
		{name: "tenant not allowed", token: signMSIToken(t, k1, jose.RS256, "k1", f.claims(otherTenant)), wantErr: "not allowed"},
		{name: "issuer of another tenant", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["iss"] = f.v1Issuer(otherTenant) })), wantErr: "is not tenant"},
		{name: "issuer of another host", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["iss"] = "https://evil.example/" + testTenant + "/" })), wantErr: "is not tenant"},
		{name: "unknown kid", token: signMSIToken(t, stranger, jose.RS256, "nope", f.claims(testTenant)), wantErr: "no key"},
		{name: "known kid, wrong key", token: signMSIToken(t, stranger, jose.RS256, "k1", f.claims(testTenant)), wantErr: "signature"},
		{name: "no kid", token: signMSIToken(t, k1, jose.RS256, "", f.claims(testTenant)), wantErr: "no kid"},
		{name: "PS256", token: signMSIToken(t, k1, jose.PS256, "k1", f.claims(testTenant)), wantErr: "parse"},
		{name: "HS256", token: signMSIToken(t, []byte("0123456789abcdef0123456789abcdef"), jose.HS256, "k1", f.claims(testTenant)), wantErr: "parse"},
		{name: "no oid", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { delete(c, "oid") })), wantErr: "no oid", signed: true},
		{name: "user token (scp)", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["scp"] = "user_impersonation" })), wantErr: "for a user", signed: true},
		{name: "user token (idtyp)", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["idtyp"] = "user" })), wantErr: "for a user", signed: true},
		// A client-credentials token of an ordinary service principal:
		// an app token with no user claims, but no xms_mirid either.
		{name: "service principal token", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { delete(c, "idtyp"); delete(c, "xms_mirid") })), wantErr: "not a managed identity", signed: true},
		{name: "app token without xms_mirid", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { delete(c, "xms_mirid") })), wantErr: "not a managed identity", signed: true},
		{name: "xms_mirid not a resource ID", token: signMSIToken(t, k1, jose.RS256, "k1", with(func(c map[string]any) { c["xms_mirid"] = "web-id" })), wantErr: "not a managed identity", signed: true},
		{name: "empty", token: " ", wantErr: "empty"},
		{name: "oversized", token: strings.Repeat("a", maxAzureTokenLen+1), wantErr: "more than"},
		{name: "not a jwt", token: "a.b.c", wantErr: "parse"},
	}
	a := newTestMSIAttestor(t, f)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := a.Attest(context.Background(), tc.token)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if c.TenantID != testTenant || c.ObjectID != testObjectID {
					t.Fatalf("claims = %+v", c)
				}
				return
			}
			if !errors.Is(err, ErrMSITokenRejected) {
				t.Fatalf("err = %v, want ErrMSITokenRejected", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if got := errors.Is(err, ErrMSITokenUntrusted); got == tc.signed {
				t.Fatalf("errors.Is(err, ErrMSITokenUntrusted) = %v for %v", got, err)
			}
			if (c != nil) != tc.signed {
				t.Fatalf("claims = %+v with %v", c, err)
			}
		})
	}
}

// A tid that names one allowed tenant cannot ride on another allowed
// tenant's issuer.
func TestAzureMSITidMustMatchIssuerTenant(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f, testTenant, otherTenant)
	c := f.claims(testTenant)
	c["iss"] = f.v1Issuer(otherTenant)
	_, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", c))
	if !errors.Is(err, ErrMSITokenRejected) || !strings.Contains(err.Error(), "is not tenant") {
		t.Fatalf("err = %v", err)
	}
	if _, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(otherTenant))); err != nil {
		t.Fatalf("second tenant: %v", err)
	}
}

func TestAzureMSIKeyRotationAndOutage(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f)
	ctx := context.Background()
	if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatal(err)
	}
	hits := f.jwksHits.Load()
	if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatal(err)
	}
	if f.jwksHits.Load() != hits {
		t.Fatal("a known kid re-fetched the JWKS")
	}

	// A new key published before the cooldown has passed since the first
	// fetch is not picked up yet; once it has, it is.
	f.addKey(t, "k2")
	tok := signMSIToken(t, f.key("k2"), jose.RS256, "k2", f.claims(testTenant))
	if _, err := a.Attest(ctx, tok); !errors.Is(err, ErrMSITokenRejected) {
		t.Fatalf("new kid inside cooldown: %v", err)
	}
	for _, i := range a.tenants[testTenant].issuers {
		i.lastRefresh = time.Now().Add(-azureRefreshCooldown)
	}
	if _, err := a.Attest(ctx, tok); err != nil {
		t.Fatalf("rotated key: %v", err)
	}

	// Entra unreachable: an unknown kid is an infrastructure error, not a
	// rejection.
	f.down.Store(true)
	for _, i := range a.tenants[testTenant].issuers {
		i.lastRefresh = time.Now().Add(-azureRefreshCooldown)
	}
	_, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k3", f.claims(testTenant)))
	if err == nil || errors.Is(err, ErrMSITokenRejected) {
		t.Fatalf("outage: %v", err)
	}
	// A cached key keeps working through a day-old cache when the
	// refresh fails, but not past azureJWKSMaxAge.
	for _, i := range a.tenants[testTenant].issuers {
		i.lastRefresh = time.Now().Add(-azureJWKSRefreshAfter)
	}
	if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatalf("stale cache during outage: %v", err)
	}
	for _, i := range a.tenants[testTenant].issuers {
		i.lastRefresh = time.Now().Add(-azureJWKSMaxAge)
	}
	_, err = a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant)))
	if err == nil || errors.Is(err, ErrMSITokenRejected) {
		t.Fatalf("cache past max age during outage: %v", err)
	}
	// Once Entra is back and the backoff has passed, the set is replaced.
	f.down.Store(false)
	for _, i := range a.tenants[testTenant].issuers {
		i.failedAt = time.Now().Add(-azureFailureBackoff)
	}
	if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatalf("after outage: %v", err)
	}
}

// The discovery documents are read again after a day. An outage then keeps
// the last ones, an unchanged document keeps the cached keys, and a moved
// jwks_uri is followed.
func TestAzureMSIDiscoveryIsReadAgain(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f)
	tenant := a.tenants[testTenant]
	attest := func(what string) {
		t.Helper()
		if _, err := a.Attest(t.Context(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	expire := func() { tenant.fetchedAt = time.Now().Add(-azureDiscoveryRefreshAfter) }
	attest("first token")
	hits := f.jwksHits.Load()

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	f.down.Store(true)
	expire()
	attest("outage")
	attest("outage, inside the backoff")
	if got := strings.Count(logs.String(), "refreshing the discovery documents failed"); got != 1 {
		t.Errorf("logged the failed refresh %d times, want once: %s", got, logs.String())
	}
	f.down.Store(false)
	tenant.failedAt = time.Now().Add(-azureFailureBackoff)
	attest("unchanged documents")
	if got := f.jwksHits.Load(); got != hits {
		t.Errorf("JWKS fetched %d more times for unchanged documents", got-hits)
	}

	f.moved.Store(true)
	expire()
	attest("moved jwks_uri")
	for _, i := range tenant.issuers {
		if !strings.HasSuffix(i.jwksURI, "/moved/discovery/v2.0/keys") {
			t.Errorf("issuer %s still reads %s", i.issuer, i.jwksURI)
		}
	}
}

// A failed fetch is remembered for azureFailureBackoff, so a burst of
// tokens with unknown kids during an outage asks Entra once.
func TestAzureMSIFailureBackoff(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f)
	ctx := context.Background()
	if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatal(err)
	}
	f.down.Store(true)
	for _, i := range a.tenants[testTenant].issuers {
		i.lastRefresh = time.Now().Add(-azureRefreshCooldown)
	}
	before := f.downHits.Load()
	for range 5 {
		if _, err := a.Attest(ctx, signMSIToken(t, f.key("k1"), jose.RS256, "nope", f.claims(testTenant))); err == nil || errors.Is(err, ErrMSITokenRejected) {
			t.Fatalf("err = %v", err)
		}
	}
	if got := f.downHits.Load() - before; got != 1 {
		t.Fatalf("JWKS fetched %d times during the backoff, want 1", got)
	}
}

// Concurrent first tokens share one discovery and one JWKS fetch, and
// a caller whose context ends stops waiting for a slow Entra.
func TestAzureMSISharedFetchAndCancel(t *testing.T) {
	release := make(chan struct{})
	var hits atomic.Int32
	f := newFakeEntra(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		f.srv.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(slow.Close)
	a, err := NewAzureMSIAttestor(AzureMSIConfig{
		Tenants: []string{testTenant}, Audiences: []string{testAudience},
		Authority: slow.URL, HTTPClient: slow.Client(),
		Now: func() time.Time { return msiNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := a.Attest(ctx, tok); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("caller waited for the fetch past its context")
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := a.Attest(context.Background(), tok)
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Two discovery documents; the JWKS is served by f.srv directly.
	if got := hits.Load(); got != 2 {
		t.Fatalf("discovery fetched %d times, want 2", got)
	}
	if got := f.jwksHits.Load(); got != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", got)
	}
}

// Values from an unverified token are clipped before they reach an
// error, which is audited and returned to the caller.
func TestAzureMSIClipsUnverifiedValuesInErrors(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f)
	long := strings.Repeat("x", 4096)
	cases := map[string]string{
		"tid": signMSIToken(t, f.key("k1"), jose.RS256, "k1", func() map[string]any { c := f.claims(testTenant); c["tid"] = long; return c }()),
		"iss": signMSIToken(t, f.key("k1"), jose.RS256, "k1", func() map[string]any { c := f.claims(testTenant); c["iss"] = long; return c }()),
		"kid": signMSIToken(t, f.key("k1"), jose.RS256, long, f.claims(testTenant)),
	}
	for name, tok := range cases {
		_, err := a.Attest(context.Background(), tok)
		if !errors.Is(err, ErrMSITokenRejected) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if strings.Contains(err.Error(), strings.Repeat("x", maxErrValueLen+1)) {
			t.Fatalf("%s: error carries the whole value: %d bytes", name, len(err.Error()))
		}
	}
}

// A tenant ID given in upper case still matches Entra's lower-case tid,
// and {tenant_id} renders in lower case.
func TestAzureMSIUpperCaseTenant(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f, strings.ToUpper(testTenant))
	c, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant)))
	if err != nil {
		t.Fatal(err)
	}
	if c.TenantID != testTenant {
		t.Fatalf("TenantID = %s", c.TenantID)
	}
}

// Discovery does not follow a redirect to plain http, and an upstream
// error body is not echoed.
func TestAzureMSIRedirectAndErrorBody(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
		notWant string
	}{
		{"redirect to http", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://keys.example/", http.StatusFound)
		}, "must use https", ""},
		{"error body", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "secret upstream detail", http.StatusInternalServerError)
		}, "returned 500", "secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			t.Cleanup(srv.Close)
			a, err := NewAzureMSIAttestor(AzureMSIConfig{
				Tenants: []string{testTenant}, Audiences: []string{testAudience},
				Authority: srv.URL, HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Attest(context.Background(), signMSIToken(t, key, jose.RS256, "k1", (&fakeEntra{}).claims(testTenant)))
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.notWant != "" && strings.Contains(err.Error(), tc.notWant)) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestAzureMSIDiscoveryOutageIsNotARejection(t *testing.T) {
	f := newFakeEntra(t)
	f.down.Store(true)
	a := newTestMSIAttestor(t, f)
	_, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant)))
	if err == nil || errors.Is(err, ErrMSITokenRejected) {
		t.Fatalf("err = %v", err)
	}
	// The failure is remembered for the backoff, then retried.
	f.down.Store(false)
	if _, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err == nil {
		t.Fatal("discovery retried inside the backoff")
	}
	a.tenants[testTenant].failedAt = time.Now().Add(-azureFailureBackoff)
	if _, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", f.claims(testTenant))); err != nil {
		t.Fatal(err)
	}
}

func TestNewAzureMSIAttestorValidates(t *testing.T) {
	cases := []struct {
		name string
		cfg  AzureMSIConfig
	}{
		{"no tenant", AzureMSIConfig{Audiences: []string{"a"}}},
		{"no audience", AzureMSIConfig{Tenants: []string{testTenant}}},
		{"blank audience", AzureMSIConfig{Tenants: []string{testTenant}, Audiences: []string{" "}}},
		{"tenant with a slash", AzureMSIConfig{Tenants: []string{"a/b"}, Audiences: []string{"a"}}},
		{"empty tenant", AzureMSIConfig{Tenants: []string{""}, Audiences: []string{"a"}}},
		{"domain name tenant", AzureMSIConfig{Tenants: []string{"contoso.onmicrosoft.com"}, Audiences: []string{"a"}}},
		{"http authority", AzureMSIConfig{Tenants: []string{testTenant}, Audiences: []string{"a"}, Authority: "http://login.example"}},
		{"not a url", AzureMSIConfig{Tenants: []string{testTenant}, Audiences: []string{"a"}, Authority: "login"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAzureMSIAttestor(tc.cfg); err == nil {
				t.Fatal("want error")
			}
		})
	}
	a, err := NewAzureMSIAttestor(AzureMSIConfig{Tenants: []string{otherTenant, testTenant}, Audiences: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(a.Tenants(), ","); got != otherTenant+","+testTenant {
		t.Fatalf("Tenants() = %s", got)
	}
	if got := a.tenants[testTenant].metadataURLs[0]; got != DefaultAzureAuthority+"/"+testTenant+"/.well-known/openid-configuration" {
		t.Fatalf("v1 metadata url = %s", got)
	}
	var nilAttestor *AzureMSIAttestor
	if _, err := nilAttestor.Attest(context.Background(), "x"); err == nil {
		t.Fatal("nil attestor attested")
	}
}

func TestParseAzureResourceID(t *testing.T) {
	cases := []struct {
		in   string
		want azureResourceID
		ok   bool
	}{
		{testMIResouceID, azureResourceID{"00000000-0000-0000-0000-000000000001", "rg-web", "microsoft.managedidentity", "userassignedidentities", "web-id"}, true},
		// Lowercased, since Azure does not keep one case for these.
		{"/subscriptions/S/resourceGroups/RG/providers/Microsoft.Compute/virtualMachines/VM-1", azureResourceID{"s", "rg", "microsoft.compute", "virtualmachines", "vm-1"}, true},
		// A child resource's last segment does not name it on its own.
		{"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/app/slots/web-id", azureResourceID{}, false},
		{"/subscriptions/s/resourceGroups/rg", azureResourceID{}, false},
		{"/subscriptions/s/other/rg/providers/a/b/c", azureResourceID{}, false},
		{"/subscriptions//resourceGroups/rg/providers/a/b/c", azureResourceID{}, false},
		{"", azureResourceID{}, false},
	}
	for _, tc := range cases {
		got, ok := parseAzureResourceID(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseAzureResourceID(%q) = %+v %v", tc.in, got, ok)
		}
	}
}

// U+212A and U+0130 lowercase to ASCII "k" and "i" under Unicode rules;
// a resource group named with one must not get the ID of the ASCII name.
func TestAzureMSILookalikeResourceGroup(t *testing.T) {
	f := newFakeEntra(t)
	a := newTestMSIAttestor(t, f)
	const tmpl = "spiffe://omega.local/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_type}/{resource_name}"
	for _, tc := range []struct {
		group string
		ok    bool
	}{
		{"INFRA-K8S", true},
		{"infra-\u212A8s", false},
		{"\u0130nfra-k8s", false},
	} {
		c := f.claims(testTenant)
		c["xms_mirid"] = strings.Replace(testMIResouceID, "rg-web", tc.group, 1)
		claims, err := a.Attest(context.Background(), signMSIToken(t, f.key("k1"), jose.RS256, "k1", c))
		if err != nil {
			t.Fatalf("%+q: %v", tc.group, err)
		}
		rendered, err := RenderAzureMSISPIFFEID(tmpl, claims)
		if err == nil {
			_, err = spiffeid.FromString(rendered)
		}
		if (err == nil) != tc.ok {
			t.Errorf("%+q rendered %+q, err %v", tc.group, rendered, err)
		}
	}
}

func TestRenderAzureMSISPIFFEID(t *testing.T) {
	full := &AzureMSIClaims{TenantID: "t", ObjectID: "o", SubscriptionID: "s", ResourceGroup: "rg",
		ResourceProvider: "Microsoft.ManagedIdentity", ResourceType: "userAssignedIdentities", ResourceName: "web-id"}
	cases := []struct {
		name, tmpl, want, wantErr string
		c                         *AzureMSIClaims
	}{
		{name: "default", tmpl: "spiffe://omega.local/azure/{tenant_id}/{object_id}", c: full, want: "spiffe://omega.local/azure/t/o"},
		{name: "resource", tmpl: "spiffe://omega.local/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_type}/{resource_name}", c: full,
			want: "spiffe://omega.local/azure/s/rg/Microsoft.ManagedIdentity/userAssignedIdentities/web-id"},
		{name: "resource group only", tmpl: "spiffe://omega.local/azure/{resource_group}/{object_id}", c: full, want: "spiffe://omega.local/azure/rg/o"},
		{name: "resource without xms_mirid", tmpl: "spiffe://omega.local/azure/{resource_group}", c: &AzureMSIClaims{TenantID: "t", ObjectID: "o"}, wantErr: "empty"},
		{name: "resource name alone", tmpl: "spiffe://omega.local/azure/{resource_name}", c: full, wantErr: "{subscription_id}, {resource_group}, {resource_provider}, {resource_type}"},
		{name: "resource name without type", tmpl: "spiffe://omega.local/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_name}", c: full, wantErr: "without {resource_type}"},
		{name: "nil", tmpl: "x", wantErr: "nil"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderAzureMSISPIFFEID(tc.tmpl, tc.c)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

// Metadata that does not describe the tenant, or points its keys at a
// plain-http host, fails the token without counting as a rejection.
func TestAzureMSIBadMetadata(t *testing.T) {
	cases := []struct {
		name, body, wantErr string
	}{
		{"issuer of another tenant", `{"issuer":"https://sts.windows.net/` + otherTenant + `/","jwks_uri":"https://keys.example/k"}`, "names issuer"},
		{"tenant elsewhere in the issuer", `{"issuer":"https://evil.example/x/` + testTenant + `/","jwks_uri":"https://keys.example/k"}`, "names issuer"},
		{"tenant in the issuer host", `{"issuer":"https://` + testTenant + `.example/","jwks_uri":"https://keys.example/k"}`, "names issuer"},
		{"relative issuer", `{"issuer":"/` + testTenant + `/","jwks_uri":"https://keys.example/k"}`, "names issuer"},
		{"no jwks_uri", `{"issuer":"https://sts.windows.net/` + testTenant + `/"}`, "no usable jwks_uri"},
		{"http jwks_uri", `{"issuer":"https://sts.windows.net/` + testTenant + `/","jwks_uri":"http://keys.example/k"}`, "must use https"},
		{"ftp jwks_uri", `{"issuer":"https://sts.windows.net/` + testTenant + `/","jwks_uri":"ftp://keys.example/k"}`, "must use https"},
		{"not json", `nope`, "decode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			a, err := NewAzureMSIAttestor(AzureMSIConfig{
				Tenants: []string{testTenant}, Audiences: []string{testAudience},
				Authority: srv.URL, HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			f := &fakeEntra{}
			_, err = a.Attest(context.Background(), signMSIToken(t, key, jose.RS256, "k1", f.claims(testTenant)))
			if err == nil || errors.Is(err, ErrMSITokenRejected) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want an unwrapped error containing %q", err, tc.wantErr)
			}
		})
	}
}
