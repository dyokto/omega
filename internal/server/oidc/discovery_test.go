package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/dyokto/omega/internal/server/oidc"
)

// movingIDP serves discovery and two key sets. Discovery points at
// whichever path jwksPath names, and can be made to fail.
type movingIDP struct {
	server   *httptest.Server
	issuer   string
	discHits atomic.Int32
	failDisc atomic.Bool
	jwksHits atomic.Int32
	failJWKS atomic.Bool
	noKeys   atomic.Bool // the key sets are served empty
	// discGate, when set, holds discovery answers until it is closed.
	discGate atomic.Pointer[chan struct{}]
	mu       sync.Mutex
	jwksPath string
	jwksURI  string // overrides issuer+jwksPath when set
	keys     map[string]jose.JSONWebKey
	signers  map[string]jose.Signer
	now      *time.Time // the registry clock, so tokens follow it
}

func newMovingIDP(t *testing.T, tls bool) *movingIDP {
	t.Helper()
	m := &movingIDP{jwksPath: "/jwks-a.json", keys: map[string]jose.JSONWebKey{}, signers: map[string]jose.Signer{}}
	for _, kid := range []string{"a", "b"} {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: kid}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.signers[kid] = s
		m.keys[kid] = jose.JSONWebKey{Key: priv.Public(), KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		m.discHits.Add(1)
		if g := m.discGate.Load(); g != nil {
			<-*g
		}
		if m.failDisc.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		m.mu.Lock()
		uri := m.jwksURI
		if uri == "" {
			uri = m.issuer + m.jwksPath
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": m.issuer, "jwks_uri": uri})
	})
	// Each key set lives at its own path and holds only its own key.
	for _, kid := range []string{"a", "b"} {
		key := m.keys[kid]
		mux.HandleFunc("/jwks-"+kid+".json", func(w http.ResponseWriter, _ *http.Request) {
			m.jwksHits.Add(1)
			if m.failJWKS.Load() {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			if m.noKeys.Load() {
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}})
				return
			}
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
		})
	}
	if tls {
		m.server = httptest.NewTLSServer(mux)
	} else {
		m.server = httptest.NewServer(mux)
	}
	m.issuer = m.server.URL
	t.Cleanup(m.server.Close)
	return m
}

func (m *movingIDP) token(t *testing.T, kid string) string {
	t.Helper()
	raw, err := jwt.Signed(m.signers[kid]).Claims(map[string]any{
		"iss": m.issuer, "sub": "alice", "aud": "omega-test",
		"iat": m.now.Unix(), "exp": m.now.Add(5 * time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (m *movingIDP) registry(t *testing.T) (*oidc.Registry, *time.Time) {
	t.Helper()
	reg, err := oidc.NewRegistry([]oidc.IDPConfig{{
		Name: "corp", Issuer: m.issuer, Audiences: []string{"omega-test"},
		SPIFFEIDTemplate: "spiffe://omega.local/humans/{sub}",
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	oidc.SetClockForTest(reg, func() time.Time { return now })
	m.now = &now
	oidc.SetHTTPClientForTest(reg, m.server.Client())
	return reg, &now
}

func TestDiscoveryIsCachedUntilMaxAge(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	for i := range 3 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
			t.Fatalf("validate %d: %v", i, err)
		}
	}
	if got := idp.discHits.Load(); got != 1 {
		t.Fatalf("discovery fetched %d times within its max age, want 1", got)
	}
	*now = now.Add(oidc.DiscoveryMaxAgeForTest + time.Second)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate after max age: %v", err)
	}
	if got := idp.discHits.Load(); got != 2 {
		t.Fatalf("discovery fetched %d times after its max age, want 2", got)
	}
}

func TestUnknownKidFollowsMovedJWKSURI(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate with key a: %v", err)
	}
	// The IdP rotates to key b and publishes it at a new jwks_uri; the
	// old location never learns key b.
	idp.mu.Lock()
	idp.jwksPath = "/jwks-b.json"
	idp.mu.Unlock()
	*now = now.Add(time.Minute)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "b")); err != nil {
		t.Fatalf("validate with key b after the move: %v", err)
	}
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
		t.Fatal("key a still validates after discovery moved to key b's set")
	}
}

func TestUnknownKidRediscoveryHasCooldown(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	for range 5 {
		_, _ = reg.Validate(ctx, "corp", idp.token(t, "b"))
	}
	if got := idp.discHits.Load(); got != 2 {
		t.Fatalf("unknown kids fetched discovery %d times, want 2 (one after the cooldown)", got)
	}
}

func TestFailedRediscoveryKeepsLastDocument(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatal(err)
	}
	idp.failDisc.Store(true)
	*now = now.Add(oidc.DiscoveryMaxAgeForTest + time.Second)
	for i := range 3 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
			t.Fatalf("validate %d while discovery is down: %v", i, err)
		}
	}
	if got := idp.discHits.Load(); got != 2 {
		t.Fatalf("failed discovery fetched %d times within the cooldown, want 2", got)
	}
}

func TestFailedFirstDiscoveryIsRetriedAfterCooldown(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	idp.failDisc.Store(true)
	for range 3 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
			t.Fatal("validate succeeded without discovery")
		}
	}
	if got := idp.discHits.Load(); got != 1 {
		t.Fatalf("failed discovery fetched %d times within the cooldown, want 1", got)
	}
	idp.failDisc.Store(false)
	*now = now.Add(time.Minute)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate after the cooldown: %v", err)
	}
}

func TestHTTPSIssuerRefusesPlainJWKSURI(t *testing.T) {
	idp := newMovingIDP(t, true)
	idp.jwksURI = "http://" + strings.TrimPrefix(idp.issuer, "https://") + "/jwks-a.json"
	reg, _ := idp.registry(t)
	_, err := reg.Validate(context.Background(), "corp", idp.token(t, "a"))
	if err == nil || !strings.Contains(err.Error(), "is not https") {
		t.Fatalf("want a refusal of the http jwks_uri, got %v", err)
	}
}

func TestCancelledCallerDoesNotHoldOffDiscovery(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, _ := idp.registry(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := reg.Validate(cancelled, "corp", idp.token(t, "a")); err == nil {
		t.Fatal("validate with a cancelled context succeeded")
	}
	// The IdP did nothing wrong: the next caller fetches at once.
	if _, err := reg.Validate(context.Background(), "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate after a cancelled caller: %v", err)
	}
}

func TestKnownKidDoesNotWaitForRediscovery(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	tok := idp.token(t, "a")
	if _, err := reg.Validate(ctx, "corp", tok); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	idp.discGate.Store(&gate)
	defer close(gate)
	*now = now.Add(oidc.DiscoveryMaxAgeForTest + time.Second)
	tok = idp.token(t, "a")
	// One caller starts the refetch and waits on the IdP...
	go func() { _, _ = reg.Validate(ctx, "corp", tok) }()
	deadline := time.Now().Add(5 * time.Second)
	for idp.discHits.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the refetch never reached the IdP")
		}
		time.Sleep(time.Millisecond)
	}
	// ...and another is answered from the cached document meanwhile.
	done := make(chan error, 1)
	go func() { _, err := reg.Validate(ctx, "corp", tok); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("validate during the refetch: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("validate waited for the discovery refetch")
	}
}

func TestFailedJWKSFetchStartsCooldown(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	idp.failJWKS.Store(true)
	for range 3 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
			t.Fatal("validate succeeded without keys")
		}
	}
	if got := idp.jwksHits.Load(); got != 1 {
		t.Fatalf("a failing key set was fetched %d times within the cooldown, want 1", got)
	}
	idp.failJWKS.Store(false)
	*now = now.Add(time.Minute)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate after the cooldown: %v", err)
	}
}

func TestStaleDiscoveryFailsClosedPastLimit(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatal(err)
	}
	idp.failDisc.Store(true)
	*now = now.Add(oidc.DiscoveryStaleLimitForTest - time.Hour)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate within the stale limit: %v", err)
	}
	*now = now.Add(2 * time.Hour)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
		t.Fatal("validate succeeded on a document older than the stale limit")
	}
	idp.failDisc.Store(false)
	*now = now.Add(time.Minute)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate once discovery answers again: %v", err)
	}
}

func TestHTTPSSchemeIsCaseInsensitive(t *testing.T) {
	idp := newMovingIDP(t, true)
	idp.jwksURI = "HTTPS://" + strings.TrimPrefix(idp.issuer, "https://") + "/jwks-a.json"
	reg, _ := idp.registry(t)
	if _, err := reg.Validate(context.Background(), "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("an HTTPS:// jwks_uri was refused: %v", err)
	}
}

// A key the IdP withdrew must stop verifying tokens without waiting for a
// token that names an unknown kid.
func TestWithdrawnKeyStopsVerifying(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatal(err)
	}
	idp.noKeys.Store(true)
	*now = now.Add(oidc.DiscoveryMaxAgeForTest + time.Second)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
		t.Fatal("a token signed with a withdrawn key was accepted")
	}
}

// While the key endpoint is down the last good key set stands in, for as
// long as the last good discovery document does.
func TestStaleJWKSFailsClosedPastLimit(t *testing.T) {
	idp := newMovingIDP(t, false)
	reg, now := idp.registry(t)
	ctx := context.Background()
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatal(err)
	}
	idp.failJWKS.Store(true)
	*now = now.Add(oidc.DiscoveryStaleLimitForTest - time.Hour)
	for i := range 3 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
			t.Fatalf("validate %d within the stale limit: %v", i, err)
		}
	}
	if got := idp.jwksHits.Load(); got != 2 {
		t.Fatalf("a failing key set was fetched %d times within the cooldown, want 2", got)
	}
	*now = now.Add(2 * time.Hour)
	for i := range 2 {
		if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err == nil {
			t.Fatalf("validate %d succeeded on keys older than the stale limit", i)
		}
	}
	idp.failJWKS.Store(false)
	*now = now.Add(time.Minute)
	if _, err := reg.Validate(ctx, "corp", idp.token(t, "a")); err != nil {
		t.Fatalf("validate once the keys are served again: %v", err)
	}
}
