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
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	workloadpb "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/dyokto/omega/internal/agent/attestor"
	"github.com/dyokto/omega/internal/server/api"
)

const (
	outageUID = 501
	outageID  = "spiffe://omega.local/web"
)

// issuer signs SVIDs valid for an hour from two minutes ago, or answers
// with status when it is set.
type issuer struct {
	server   *httptest.Server
	status   atomic.Int32
	requests atomic.Int32
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle := generateFixtureBundlePEM(t)
	i := &issuer{}
	i.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := i.requests.Add(1)
		if code := i.status.Load(); code != 0 {
			http.Error(w, "no", int(code))
			return
		}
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
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(n)), NotBefore: time.Now().Add(-2 * time.Minute), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
		if err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(api.IssueSVIDResponse{SVID: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Bundle: bundle})
	}))
	t.Cleanup(i.server.Close)
	return i
}

func TestCachedSVIDSurvivesAnOutage(t *testing.T) {
	for name, fail := range map[string]func(*issuer){
		"unreachable":   func(i *issuer) { i.server.Close() },
		"not leader":    func(i *issuer) { i.status.Store(http.StatusServiceUnavailable) },
		"ca is failing": func(i *issuer) { i.status.Store(http.StatusBadRequest) },
	} {
		t.Run(name, func(t *testing.T) {
			i := newIssuer(t)
			s := NewServer(i.server.URL, nil)
			now := time.Now()
			s.now = func() time.Time { return now }
			first, err := s.getOrRefresh(t.Context(), "uid:501", outageID)
			if err != nil {
				t.Fatal(err)
			}
			fail(i)

			now = now.Add(45 * time.Minute)
			got, err := s.getOrRefresh(t.Context(), "uid:501", outageID)
			if err != nil || got != first {
				t.Fatalf("past mid-life: %v, want the cached SVID", err)
			}
			if _, err := s.getOrRefresh(t.Context(), "uid:501", "spiffe://omega.local/other"); err == nil {
				t.Error("the cached SVID was served for another identity")
			}
			now = first.notAfter
			if _, err := s.getOrRefresh(t.Context(), "uid:501", outageID); err == nil {
				t.Error("an expired SVID was served")
			}
		})
	}
}

// A refusal means the agent may no longer obtain the identity, and an
// outage after it must not bring the cached SVID back.
func TestRefusalDropsTheCachedSVID(t *testing.T) {
	i := newIssuer(t)
	s := NewServer(i.server.URL, nil)
	now := time.Now()
	s.now = func() time.Time { return now }
	if _, err := s.getOrRefresh(t.Context(), "uid:501", outageID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(45 * time.Minute)
	i.status.Store(http.StatusForbidden)
	if _, err := s.getOrRefresh(t.Context(), "uid:501", outageID); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("refused: %v, want PermissionDenied", err)
	}
	i.server.Close()
	if _, err := s.getOrRefresh(t.Context(), "uid:501", outageID); err == nil {
		t.Error("the cached SVID was served after a refusal")
	}
}

type svidStream struct {
	grpc.ServerStream
	ctx  context.Context
	sent chan *workloadpb.X509SVIDResponse
}

func (s *svidStream) Context() context.Context { return s.ctx }
func (s *svidStream) Send(r *workloadpb.X509SVIDResponse) error {
	s.sent <- r
	return nil
}

// An open stream outlives the outage: it does not repeat the SVID the
// workload holds, and sends the new one when the control plane is back.
func TestStreamSendsANewSVIDAfterAnOutage(t *testing.T) {
	i := newIssuer(t)
	s := NewServer(i.server.URL, Mapping{outageUID: outageID})
	s.svidRetry = 5 * time.Millisecond
	// Age the cached SVID so the stream starts past its mid-life.
	old, err := s.getOrRefresh(t.Context(), "uid:501", outageID)
	if err != nil {
		t.Fatal(err)
	}
	old.notBefore = time.Now().Add(-2 * time.Hour)
	i.status.Store(http.StatusServiceUnavailable)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = peer.NewContext(ctx, &peer.Peer{Addr: &attestor.CredAddr{Base: &net.UnixAddr{}, Creds: attestor.Creds{UID: outageUID}}})
	stream := &svidStream{ctx: ctx, sent: make(chan *workloadpb.X509SVIDResponse, 10)}
	done := make(chan error, 1)
	go func() { done <- s.FetchX509SVID(&workloadpb.X509SVIDRequest{}, stream) }()

	select {
	case got := <-stream.sent:
		if string(got.Svids[0].X509Svid) != string(old.svidDER) {
			t.Fatal("the first response is not the cached SVID")
		}
	case err := <-done:
		t.Fatalf("the stream ended without an SVID: %v", err)
	}
	for before := i.requests.Load(); i.requests.Load() < before+3; {
		select {
		case <-stream.sent:
			t.Fatal("the same SVID was sent again")
		case err := <-done:
			t.Fatalf("the stream ended during the outage: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	i.status.Store(0)
	select {
	case got := <-stream.sent:
		if string(got.Svids[0].X509Svid) == string(old.svidDER) {
			t.Error("the old SVID was sent after the outage")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no new SVID after the outage")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("stream: %v", err)
	}
}
