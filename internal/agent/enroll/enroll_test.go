package enroll_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dyokto/omega/internal/agent/enroll"
	"github.com/dyokto/omega/internal/server/api"
)

const nodeID = "spiffe://omega.local/nodes/n1"

// fakeCP is a control plane that redeems one token and renews for the
// SPIFFE ID it issued, signing with a throwaway CA.
type fakeCP struct {
	t        *testing.T
	key      *ecdsa.PrivateKey
	ca       *x509.Certificate
	lifetime time.Duration
	token    string

	mu       sync.Mutex
	redeems  int
	renewals int
	fail     int // answer this many renewals with 503
	wrongKey bool
}

func newFakeCP(t *testing.T, lifetime time.Duration) (*fakeCP, *httptest.Server) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	f := &fakeCP{t: t, key: key, ca: ca, lifetime: lifetime, token: "tok"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/attest/join-token", func(w http.ResponseWriter, r *http.Request) {
		var req api.JoinTokenAttestRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.Token != f.token || f.redeems > 0 {
			http.Error(w, `{"error":"join token is unknown, expired or already used"}`, http.StatusUnauthorized)
			return
		}
		f.redeems++
		f.issue(w, req.CSR)
	})
	mux.HandleFunc("POST /v1/svid", func(w http.ResponseWriter, r *http.Request) {
		var req api.IssueSVIDRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail > 0 {
			f.fail--
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if req.SPIFFEID != nodeID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		f.renewals++
		f.issue(w, req.CSR)
	})
	mux.HandleFunc("GET /v1/bundle", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeCP) issue(w http.ResponseWriter, csrPEM string) {
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		f.t.Errorf("csr: %v", err)
		return
	}
	pub := csr.PublicKey
	if f.wrongKey {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub = &other.PublicKey
	}
	u, _ := url.Parse(nodeID)
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), URIs: []*url.URL{u},
		NotBefore: now, NotAfter: now.Add(f.lifetime),
	}, f.ca, pub, f.key)
	if err != nil {
		f.t.Errorf("sign: %v", err)
		return
	}
	_ = json.NewEncoder(w).Encode(api.JoinTokenAttestResponse{
		SPIFFEID: nodeID,
		SVID:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Bundle:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw})),
	})
}

func files(t *testing.T) (string, string) {
	dir := t.TempDir()
	return filepath.Join(dir, "agent.pem"), filepath.Join(dir, "agent.key")
}

func TestRedeemWritesALoadableSVID(t *testing.T) {
	f, srv := newFakeCP(t, time.Hour)
	certFile, keyFile := files(t)
	if _, err := enroll.Load(certFile, keyFile, time.Now()); err == nil {
		t.Fatal("Load must fail before anything is written")
	}
	leaf, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.URIs[0].String() != nodeID {
		t.Fatalf("leaf %v", leaf.URIs)
	}
	for _, p := range []string{certFile, keyFile} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, st.Mode(), err)
		}
	}
	got, err := enroll.Load(certFile, keyFile, time.Now())
	if err != nil || !got.Equal(leaf) {
		t.Fatalf("Load: %v", err)
	}
	if _, err := enroll.Load(certFile, keyFile, leaf.NotAfter.Add(-enroll.MinRemaining/2)); err == nil {
		t.Fatal("an SVID about to expire must not be reused")
	}

	// The token is single use.
	if _, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("second redeem: %v", err)
	}
	// A failed redeem leaves the files alone.
	if again, err := enroll.Load(certFile, keyFile, time.Now()); err != nil || !again.Equal(leaf) {
		t.Fatalf("files changed by a failed redeem: %v", err)
	}
}

func TestRedeemRefusesAnSVIDForAnotherKey(t *testing.T) {
	f, srv := newFakeCP(t, time.Hour)
	f.wrongKey = true
	certFile, keyFile := files(t)
	if _, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile); err == nil || !strings.Contains(err.Error(), "not for the key") {
		t.Fatalf("redeem: %v", err)
	}
	if _, err := os.Stat(certFile); !os.IsNotExist(err) {
		t.Fatalf("nothing should be written: %v", err)
	}
}

func TestRedeemReportsBadResponses(t *testing.T) {
	for name, body := range map[string]string{
		"not json":   "nope",
		"no svid":    `{"svid":""}`,
		"not a cert": `{"svid":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			certFile, keyFile := files(t)
			if _, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, "t", certFile, keyFile); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	certFile, keyFile := files(t)
	if _, err := enroll.Redeem(t.Context(), http.DefaultClient, "http://127.0.0.1:1", "t", certFile, keyFile); err == nil {
		t.Fatal("unreachable control plane: want an error")
	}
}

func TestLoadRefusesACertificateThatIsNotAnSVID(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kd, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := files(t)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	if _, err := enroll.Load(certFile, keyFile, time.Now()); err == nil || !strings.Contains(err.Error(), "URI SAN") {
		t.Fatalf("Load: %v", err)
	}
}

func TestKeepRenewsBeforeExpiry(t *testing.T) {
	f, srv := newFakeCP(t, 2*time.Second)
	f.fail = 1
	certFile, keyFile := files(t)
	leaf, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := enroll.RenewAt(leaf); !got.Equal(leaf.NotBefore.Add(time.Second)) {
		t.Fatalf("RenewAt %s for %s..%s", got, leaf.NotBefore, leaf.NotAfter)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		enroll.Keep(ctx, srv.Client(), srv.URL, leaf, certFile, keyFile, 50*time.Millisecond)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		n := f.renewals
		f.mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d renewals after 5s", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	cur, err := enroll.Load(certFile, keyFile, time.Now().Add(-enroll.MinRemaining))
	if err != nil || !cur.NotAfter.After(leaf.NotAfter) {
		t.Fatalf("the files hold no renewed SVID: %v", err)
	}
}

// A crash between writing the new key and the new certificate leaves
// the old certificate beside the new key; Load restores the old key.
func TestLoadRestoresTheKeptKey(t *testing.T) {
	f, srv := newFakeCP(t, time.Hour)
	certFile, keyFile := files(t)
	leaf, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyFile + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("no .prev should be left after a complete write: %v", err)
	}
	old, _ := os.ReadFile(keyFile)
	if err := os.WriteFile(keyFile+".prev", old, 0o600); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kd, _ := x509.MarshalECPrivateKey(other)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := enroll.Load(certFile, keyFile, time.Now())
	if err != nil || !got.Equal(leaf) {
		t.Fatalf("Load after an interrupted write: %v", err)
	}
	if now, _ := os.ReadFile(keyFile); string(now) != string(old) {
		t.Fatal("the kept key was not put back")
	}
	if _, err := os.Stat(keyFile + ".prev"); !os.IsNotExist(err) {
		t.Fatalf(".prev left behind: %v", err)
	}
	// With no kept key, a mismatched pair is an error.
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll.Load(certFile, keyFile, time.Now()); err == nil {
		t.Fatal("a mismatched pair must not load")
	}
}

func TestRedeemReportsWriteFailures(t *testing.T) {
	dir := t.TempDir()
	for name, paths := range map[string][2]string{
		"no such directory":  {filepath.Join(dir, "missing", "a.pem"), filepath.Join(dir, "missing", "a.key")},
		"key is a directory": {filepath.Join(dir, "a.pem"), dir},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeCP(t, time.Hour)
			if _, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, paths[0], paths[1]); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestTrusted(t *testing.T) {
	f, srv := newFakeCP(t, time.Hour)
	certFile, keyFile := files(t)
	leaf, err := enroll.Redeem(t.Context(), srv.Client(), srv.URL, f.token, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := enroll.Trusted(t.Context(), srv.Client(), srv.URL, certFile, leaf); err != nil {
		t.Fatalf("own SVID: %v", err)
	}
	// Another control plane, with its own CA, does not trust it.
	_, other := newFakeCP(t, time.Hour)
	if err := enroll.Trusted(t.Context(), other.Client(), other.URL, certFile, leaf); !errors.Is(err, enroll.ErrUntrusted) {
		t.Fatalf("foreign CA: %v", err)
	}
	// Failing to fetch the bundle is not the same as an untrusted SVID.
	for name, body := range map[string]string{"404": "", "no certificates": "not pem"} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if body == "" {
				http.NotFound(w, nil)
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		err := enroll.Trusted(t.Context(), bad.Client(), bad.URL, certFile, leaf)
		bad.Close()
		if err == nil || errors.Is(err, enroll.ErrUntrusted) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := enroll.Trusted(t.Context(), srv.Client(), srv.URL, filepath.Join(t.TempDir(), "missing.pem"), leaf); err == nil {
		t.Fatal("a missing cert file must fail")
	}
}
