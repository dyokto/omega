package workloadapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	workloadpb "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"

	"github.com/dyokto/omega/internal/server/api"
)

// x509BundlesStream records what FetchX509Bundles sends.
type x509BundlesStream struct {
	grpc.ServerStream
	ctx    context.Context
	sent   []*workloadpb.X509BundlesResponse
	onSend func(n int)
}

func (s *x509BundlesStream) Context() context.Context { return s.ctx }
func (s *x509BundlesStream) Send(r *workloadpb.X509BundlesResponse) error {
	s.sent = append(s.sent, r)
	s.onSend(len(s.sent))
	return nil
}

func wantCerts(t *testing.T, what string, der []byte, want int) []*x509.Certificate {
	t.Helper()
	certs, err := x509.ParseCertificates(der)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if len(certs) != want {
		t.Fatalf("%s holds %d certificates, want %d", what, len(certs), want)
	}
	return certs
}

// The control plane's bundle holds two CAs while a CA rotation is under
// way. A workload that gets only the first cannot verify a peer whose
// SVID the other one signed.
func TestX509BundlesCarryEveryCA(t *testing.T) {
	bundle := generateFixtureBundlePEM(t) + generateFixtureBundlePEM(t)
	for name, federation := range map[string]bool{"federation endpoint": true, "single-domain fallback": false} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			if federation {
				mux.HandleFunc("/v1/federation/bundles", func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]any{"trust_domains": map[string]string{"omega.local": bundle}})
				})
			}
			mux.HandleFunc("/v1/bundle", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(bundle)) })
			srv := httptest.NewServer(mux)
			defer srv.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream := &x509BundlesStream{ctx: ctx, onSend: func(int) { cancel() }}
			if err := NewServer(srv.URL, nil).FetchX509Bundles(&workloadpb.X509BundlesRequest{}, stream); err != nil {
				t.Fatal(err)
			}
			wantCerts(t, "bundle", stream.sent[0].Bundles["omega.local"], 2)
		})
	}
}

// signForCSR answers an SVID request with a chain of leaf and
// intermediate, and a two-CA bundle.
func signForCSR(t *testing.T, w http.ResponseWriter, r *http.Request, intermediate, bundle string) {
	t.Helper()
	var req api.IssueSVIDRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		t.Error(err)
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Error(err)
		return
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Error(err)
		return
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
	if err != nil {
		t.Error(err)
		return
	}
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	_ = json.NewEncoder(w).Encode(api.IssueSVIDResponse{SVID: leaf + intermediate, Bundle: bundle})
}

func TestSVIDEntryKeepsChainAndBundle(t *testing.T) {
	bundle := generateFixtureBundlePEM(t) + generateFixtureBundlePEM(t)
	intermediate := generateFixtureBundlePEM(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signForCSR(t, w, r, intermediate, bundle)
	}))
	defer srv.Close()

	entry, err := NewServer(srv.URL, nil).getOrRefresh(t.Context(), "uid:1", "spiffe://omega.local/web")
	if err != nil {
		t.Fatal(err)
	}
	wantCerts(t, "bundle", entry.bundleDER, 2)
	chain := wantCerts(t, "svid", entry.svidDER, 2)
	// cnf.x5t#S256 names the leaf, not the chain (RFC 8705 §3.1).
	if got, want := entry.thumbprint, certThumbprintS256(chain[0].Raw); got != want {
		t.Errorf("thumbprint = %q, want the leaf's %q", got, want)
	}
}

func TestPEMCertsToDERRejectsWhatIsNotACertificate(t *testing.T) {
	ca := generateFixtureBundlePEM(t)
	key := "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"
	damaged := "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"
	for name, in := range map[string]string{
		"empty":          "",
		"key only":       key,
		"garbage":        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		"key after a CA": ca + key,
		"damaged middle": ca + damaged + ca,
		"cut short":      ca + ca[:len(ca)/2],
	} {
		if _, _, err := pemCertsToDER([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	der, _, err := pemCertsToDER([]byte("# root\n" + ca + "# next root\n" + ca + "# end\n"))
	if err != nil {
		t.Fatalf("comments between certificates: %v", err)
	}
	wantCerts(t, "commented bundle", der, 2)
}

type jwtBundlesStream struct {
	grpc.ServerStream
	ctx    context.Context
	sent   []*workloadpb.JWTBundlesResponse
	onSend func(n int)
}

func (s *jwtBundlesStream) Context() context.Context { return s.ctx }
func (s *jwtBundlesStream) Send(r *workloadpb.JWTBundlesResponse) error {
	s.sent = append(s.sent, r)
	s.onSend(len(s.sent))
	return nil
}

// A client looks a bundle up by the trust domain of the SVID it verifies,
// so one served under another name is as good as missing.
func TestBundlesAreKeyedByTheConfiguredTrustDomain(t *testing.T) {
	cp := newControlPlaneFixture(t, generateFixtureJWKS(t), generateFixtureBundlePEM(t))
	s := NewServer(cp.server.URL, nil).WithTrustDomain("prod.example")

	jwtCtx, cancelJWT := context.WithCancel(t.Context())
	defer cancelJWT()
	jwtStream := &jwtBundlesStream{ctx: jwtCtx, onSend: func(int) { cancelJWT() }}
	if err := s.FetchJWTBundles(&workloadpb.JWTBundlesRequest{}, jwtStream); err != nil {
		t.Fatal(err)
	}
	if got := jwtStream.sent[0].Bundles; len(got) != 1 || got["spiffe://prod.example"] == nil {
		t.Errorf("JWT bundles = %v, want one under spiffe://prod.example", got)
	}
	x509Ctx, cancelX509 := context.WithCancel(t.Context())
	defer cancelX509()
	x509Stream := &x509BundlesStream{ctx: x509Ctx, onSend: func(int) { cancelX509() }}
	if err := s.FetchX509Bundles(&workloadpb.X509BundlesRequest{}, x509Stream); err != nil {
		t.Fatal(err)
	}
	if got := x509Stream.sent[0].Bundles; len(got) != 1 || got["prod.example"] == nil {
		t.Errorf("X.509 bundles = %v, want one under prod.example", got)
	}
}

// A workload holds one bundle stream open for its lifetime, so a CA
// rotation has to reach it there. A failing control plane must neither
// end the stream nor shrink the set to the agent's own trust domain.
func TestX509BundlesStreamFollowsChanges(t *testing.T) {
	first, second := generateFixtureBundlePEM(t), generateFixtureBundlePEM(t)
	peer := generateFixtureBundlePEM(t)
	var step, failures atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/federation/bundles", func(w http.ResponseWriter, _ *http.Request) {
		own := first
		if step.Load() == 1 {
			if failures.Add(1) <= 3 {
				http.Error(w, "down", http.StatusInternalServerError)
				return
			}
			own = first + second
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"trust_domains": map[string]string{"omega.local": own, "peer.example": peer}})
	})
	mux.HandleFunc("/v1/bundle", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(first)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := NewServer(srv.URL, nil)
	s.bundlePoll = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream := &x509BundlesStream{ctx: ctx, onSend: func(n int) {
		if n == 1 {
			step.Store(1)
		} else {
			cancel()
		}
	}}
	if err := s.FetchX509Bundles(&workloadpb.X509BundlesRequest{}, stream); err != nil {
		t.Fatal(err)
	}
	if len(stream.sent) != 2 {
		t.Fatalf("sent %d responses, want the first bundles and the changed ones", len(stream.sent))
	}
	wantCerts(t, "first bundle", stream.sent[0].Bundles["omega.local"], 1)
	wantCerts(t, "changed bundle", stream.sent[1].Bundles["omega.local"], 2)
	wantCerts(t, "peer bundle", stream.sent[1].Bundles["peer.example"], 1)
}

// With no earlier set to keep, the agent's own bundle is better than none,
// and the federated ones follow once they can be read.
func TestX509BundlesStreamAddsFederatedDomainsLater(t *testing.T) {
	own, peer := generateFixtureBundlePEM(t), generateFixtureBundlePEM(t)
	var up atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/federation/bundles", func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"trust_domains": map[string]string{"omega.local": own, "peer.example": peer}})
	})
	mux.HandleFunc("/v1/bundle", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(own)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := NewServer(srv.URL, nil)
	s.bundlePoll = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream := &x509BundlesStream{ctx: ctx, onSend: func(n int) {
		if n == 1 {
			up.Store(true)
		} else {
			cancel()
		}
	}}
	if err := s.FetchX509Bundles(&workloadpb.X509BundlesRequest{}, stream); err != nil {
		t.Fatal(err)
	}
	if len(stream.sent) != 2 || len(stream.sent[0].Bundles) != 1 || len(stream.sent[1].Bundles) != 2 {
		t.Fatalf("sent %v, want the agent's own bundle and then both", stream.sent)
	}
}

func TestJWTBundlesStreamFollowsChanges(t *testing.T) {
	first, second := []byte(generateFixtureJWKS(t)), []byte(generateFixtureJWKS(t))
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 1, 2:
			_, _ = w.Write(first)
		case 3:
			http.Error(w, "down", http.StatusInternalServerError)
		default:
			_, _ = w.Write(second)
		}
	}))
	defer srv.Close()

	s := NewServer(srv.URL, nil)
	s.bundlePoll = 5 * time.Millisecond
	// Every look at the clock is past the JWKS cache's expiry.
	var ticks atomic.Int64
	s.now = func() time.Time { return time.Unix(0, 0).Add(time.Duration(ticks.Add(1)) * 2 * jwksCacheTTL) }
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream := &jwtBundlesStream{ctx: ctx, onSend: func(n int) {
		if n == 2 {
			cancel()
		}
	}}
	if err := s.FetchJWTBundles(&workloadpb.JWTBundlesRequest{}, stream); err != nil {
		t.Fatal(err)
	}
	if len(stream.sent) != 2 {
		t.Fatalf("sent %d responses, want one per bundle", len(stream.sent))
	}
	if got := stream.sent[1].Bundles["spiffe://omega.local"]; !bytes.Equal(got, second) {
		t.Errorf("second response = %s, want the changed JWKS", got)
	}
}

func TestX509BundlesLeaveOutOnlyTheDamagedDomain(t *testing.T) {
	ca := generateFixtureBundlePEM(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"trust_domains": map[string]string{
			"omega.local": ca, "peer.example": ca, "bad.example": ca + ca[:len(ca)/2],
		}})
	}))
	defer srv.Close()
	bundles, err := NewServer(srv.URL, nil).fetchFederationBundles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(bundles) != 2 || bundles["omega.local"] == nil || bundles["peer.example"] == nil {
		t.Errorf("bundles of %d trust domains, want omega.local and peer.example", len(bundles))
	}
}

// However many streams are open, an outage costs one request an interval.
func TestX509BundlesOutageIsAskedAboutOncePerInterval(t *testing.T) {
	ca := generateFixtureBundlePEM(t)
	var calls atomic.Int32
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if down.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"trust_domains": map[string]string{"omega.local": ca}})
	}))
	defer srv.Close()
	s := NewServer(srv.URL, nil)
	now := time.Now()
	s.now = func() time.Time { return now }
	get := func() {
		t.Helper()
		if b, err := s.x509Bundles(t.Context()); err != nil || len(b) != 1 {
			t.Fatalf("bundles %d, err %v", len(b), err)
		}
	}
	get()
	down.Store(true)
	for range 2 {
		now = now.Add(s.bundlePoll)
		before := calls.Load()
		for range 5 {
			get()
		}
		if got := calls.Load() - before; got != 1 {
			t.Errorf("asked %d times in one interval, want 1", got)
		}
	}
}
