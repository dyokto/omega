package workloadapi

import (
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
	"testing"
	"time"

	workloadpb "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"

	"github.com/dyokto/omega/internal/server/api"
)

// x509BundlesStream records what FetchX509Bundles sends.
type x509BundlesStream struct {
	grpc.ServerStream
	ctx  context.Context
	sent []*workloadpb.X509BundlesResponse
}

func (s *x509BundlesStream) Context() context.Context { return s.ctx }
func (s *x509BundlesStream) Send(r *workloadpb.X509BundlesResponse) error {
	s.sent = append(s.sent, r)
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

			stream := &x509BundlesStream{ctx: t.Context()}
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
	for name, in := range map[string]string{
		"empty":    "",
		"key only": "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
		"garbage":  "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
	} {
		if _, _, err := pemCertsToDER([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
