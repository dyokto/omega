package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/identity"
)

// rotatingCA is omega's built-in CA in a temporary data directory.
type rotatingCA struct {
	t   *testing.T
	dir string
	ca  identity.Authority
}

func newRotatingCA(t *testing.T) *rotatingCA {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	ca, err := identity.LoadOrCreate(dir, "omega.local")
	if err != nil {
		t.Fatal(err)
	}
	return &rotatingCA{t: t, dir: dir, ca: ca}
}

// step runs an `omega ca` step and the server's SIGHUP reload of the CAs.
func (r *rotatingCA) step(name string) {
	r.t.Helper()
	var err error
	switch name {
	case "prepare":
		_, err = identity.PrepareCA(r.dir)
	case "activate":
		_, err = identity.ActivateCA(r.dir)
	case "retire":
		err = identity.RetireCA(r.dir, true)
	}
	if err != nil {
		r.t.Fatalf("%s: %v", name, err)
	}
	if _, err := r.ca.(identity.CAReloader).ReloadCA(); err != nil {
		r.t.Fatalf("reload after %s: %v", name, err)
	}
}

// svid issues an X.509-SVID for id from the active CA.
func (r *rotatingCA) svid(id string) tls.Certificate {
	r.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		r.t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		r.t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		r.t.Fatal(err)
	}
	s, err := r.ca.IssueSVID(spiffeid.RequireFromString(id), csr)
	if err != nil {
		r.t.Fatal(err)
	}
	block, _ := pem.Decode(s.CertPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		r.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key, Leaf: leaf}
}

// writeServerFiles writes a server SVID from the active CA as --tls-cert
// and --tls-key, and pem as --client-ca.
func (r *rotatingCA) writeServerFiles(dir string, clientCA []byte) (certPath, keyPath, caPath string) {
	r.t.Helper()
	srv := r.svid("spiffe://omega.local/omega")
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	if err != nil {
		r.t.Fatal(err)
	}
	certPath, keyPath, caPath = filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem"), filepath.Join(dir, "client-ca.pem")
	for path, data := range map[string][]byte{
		certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate[0]}),
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		caPath:   clientCA,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	return certPath, keyPath, caPath
}

// mtlsServer serves 200 to a caller whose certificate the handshake
// verified.
func mtlsServer(t *testing.T, st *serverTLS) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	srv.TLS = st.config()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// call makes a request with client certificate cert, checking the server
// certificate against roots (PEM).
func call(t *testing.T, srv *httptest.Server, cert tls.Certificate, roots []byte) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(roots)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// The server certificate is an X.509-SVID with no DNS name, so
		// only its chain is checked here.
		InsecureSkipVerify: true, //nolint:gosec // VerifyPeerCertificate checks the chain
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		},
	}}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

// After `omega ca activate`, a workload's SVID from the new CA is accepted
// in the handshake, although --client-ca lists only the old CA (#317).
// After `omega ca retire` and a SIGHUP with a new keypair and --client-ca,
// the server presents a certificate from the new CA and refuses SVIDs from
// the retired one.
func TestServerTLSFollowsCARotation(t *testing.T) {
	r := newRotatingCA(t)
	oldBundle := r.ca.BundlePEM()
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), oldBundle)
	st, err := buildServerTLS(certPath, keyPath, caPath, false, r.ca.BundlePEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := mtlsServer(t, st)
	oldSVID := r.svid("spiffe://omega.local/workload")
	if err := call(t, srv, oldSVID, oldBundle); err != nil {
		t.Fatalf("SVID from the first CA: %v", err)
	}

	r.step("prepare")
	r.step("activate")
	newSVID := r.svid("spiffe://omega.local/workload")
	if newSVID.Leaf.CheckSignatureFrom(oldSVID.Leaf) == nil {
		t.Fatal("test setup: the new SVID is not from a new CA")
	}
	if err := call(t, srv, newSVID, oldBundle); err != nil {
		t.Fatalf("SVID from the activated CA, no restart: %v", err)
	}
	if err := call(t, srv, oldSVID, oldBundle); err != nil {
		t.Fatalf("SVID from the previous CA before retire: %v", err)
	}

	r.step("retire")
	// --client-ca still lists the retired CA, which keeps it trusted and
	// keeps the listener following the bundle.
	if err := call(t, srv, newSVID, oldBundle); err != nil {
		t.Fatalf("after retire, before --client-ca is changed: %v", err)
	}
	newBundle := r.ca.BundlePEM()
	r.writeServerFiles(filepath.Dir(certPath), newBundle)
	if err := st.reload(); err != nil {
		t.Fatal(err)
	}
	if err := call(t, srv, newSVID, newBundle); err != nil {
		t.Fatalf("after retire, a client trusting only the new CA: %v", err)
	}
	if err := call(t, srv, oldSVID, oldBundle); err == nil {
		t.Fatal("after retire, an SVID from the retired CA was accepted")
	}
}

// --client-ca alone still decides when the bundle has nothing in it,
// and a file that cannot be read on reload leaves the material in use.
func TestServerTLSReloadKeepsMaterialOnError(t *testing.T) {
	r := newRotatingCA(t)
	bundle := r.ca.BundlePEM()
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), bundle)
	st, err := buildServerTLS(certPath, keyPath, caPath, false, func() []byte { return nil })
	if err != nil {
		t.Fatal(err)
	}
	srv := mtlsServer(t, st)
	svid := r.svid("spiffe://omega.local/workload")
	if err := call(t, srv, svid, bundle); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{keyPath, caPath} {
		good, err := os.ReadFile(broken)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(broken, []byte("not pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := st.reload(); err == nil {
			t.Fatalf("reload accepted a broken %s", filepath.Base(broken))
		}
		if err := call(t, srv, svid, bundle); err != nil {
			t.Fatalf("after a failed reload of %s: %v", filepath.Base(broken), err)
		}
		if err := os.WriteFile(broken, good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := newRotatingCA(t)
	otherSVID := other.svid("spiffe://omega.local/workload")
	if err := call(t, srv, otherSVID, bundle); err == nil {
		t.Fatal("an SVID from a CA in neither --client-ca nor the bundle was accepted")
	}

	// A good --client-ca on the next SIGHUP replaces the old one.
	r.writeServerFiles(filepath.Dir(certPath), other.ca.BundlePEM())
	if err := st.reload(); err != nil {
		t.Fatal(err)
	}
	if err := call(t, srv, otherSVID, bundle); err != nil {
		t.Fatalf("SVID from the CA now in --client-ca: %v", err)
	}
	if err := call(t, srv, svid, bundle); err == nil {
		t.Fatal("SVID from the CA dropped from --client-ca was accepted")
	}
}

// The listener still offers HTTP/2: its config replaces the base one on
// every handshake.
func TestServerTLSOffersH2(t *testing.T) {
	r := newRotatingCA(t)
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), r.ca.BundlePEM())
	st, err := buildServerTLS(certPath, keyPath, caPath, true, r.ca.BundlePEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Proto))
	}))
	srv.TLS = st.config()
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // only ALPN is checked
		NextProtos:         []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("ALPN %q, want h2", got)
	}
}

// A handshake waiting on the trust bundle, as when an external issuer's
// cache has expired, does not hold up the keypair for other callers.
func TestServerTLSBundleFetchDoesNotBlockKeypair(t *testing.T) {
	r := newRotatingCA(t)
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), r.ca.BundlePEM())
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var block atomic.Bool
	st, err := buildServerTLS(certPath, keyPath, caPath, false, func() []byte {
		if block.Load() {
			entered <- struct{}{}
			<-release
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	block.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		st.current()
	}()
	<-entered
	got := make(chan struct{})
	go func() {
		_, _ = st.config().GetCertificate(&tls.ClientHelloInfo{})
		close(got)
	}()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Error("GetCertificate waited for the trust bundle")
	}
	close(release)
	<-done
}

// --client-ca stays authoritative: when it names a CA that is not Omega's,
// SVIDs from Omega's CAs are refused, before and after a rotation.
func TestServerTLSClientCAWithoutOmegaCA(t *testing.T) {
	r := newRotatingCA(t)
	other := newRotatingCA(t)
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), other.ca.BundlePEM())
	st, err := buildServerTLS(certPath, keyPath, caPath, false, r.ca.BundlePEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := mtlsServer(t, st)
	bundle := r.ca.BundlePEM()
	if err := call(t, srv, other.svid("spiffe://omega.local/workload"), bundle); err != nil {
		t.Fatalf("SVID from the CA in --client-ca: %v", err)
	}
	if err := call(t, srv, r.svid("spiffe://omega.local/workload"), bundle); err == nil {
		t.Fatal("SVID from Omega's CA, which --client-ca does not list, was accepted")
	}
	r.step("prepare")
	r.step("activate")
	if err := call(t, srv, r.svid("spiffe://omega.local/workload"), bundle); err == nil {
		t.Fatal("SVID from Omega's activated CA, which --client-ca does not list, was accepted")
	}
}

// A rotation finished before the first handshake still counts the CA
// --client-ca lists as Omega's.
func TestServerTLSRotationBeforeFirstHandshake(t *testing.T) {
	r := newRotatingCA(t)
	oldBundle := r.ca.BundlePEM()
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), oldBundle)
	st, err := buildServerTLS(certPath, keyPath, caPath, false, r.ca.BundlePEM)
	if err != nil {
		t.Fatal(err)
	}
	r.step("prepare")
	r.step("activate")
	r.step("retire")
	srv := mtlsServer(t, st)
	// The server certificate is still from the first CA.
	if err := call(t, srv, r.svid("spiffe://omega.local/workload"), oldBundle); err != nil {
		t.Fatalf("SVID from the new CA: %v", err)
	}
}

// Handshake A reads the bundle before `omega ca retire` and is slow to
// apply it; handshake B reads it after and applies it first. A must not
// put the retired CA back into the client CAs.
func TestServerTLSOlderBundleReadDoesNotWin(t *testing.T) {
	r := newRotatingCA(t)
	retiredSVID := r.svid("spiffe://omega.local/workload")
	r.step("prepare")
	r.step("activate")
	before := r.ca.BundlePEM()
	r.step("retire")
	after := r.ca.BundlePEM()
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), after)

	var next atomic.Pointer[[]byte]
	next.Store(&after)
	aRead, aGo := make(chan struct{}), make(chan struct{})
	var stallA atomic.Bool
	st, err := buildServerTLS(certPath, keyPath, caPath, false, func() []byte {
		b := *next.Load()
		if stallA.CompareAndSwap(true, false) {
			close(aRead)
			<-aGo
		}
		return b
	})
	if err != nil {
		t.Fatal(err)
	}

	next.Store(&before)
	stallA.Store(true)
	aDone := make(chan struct{})
	go func() {
		defer close(aDone)
		st.current()
	}()
	<-aRead // A holds the bundle from before the retire
	next.Store(&after)
	st.current() // B applies the bundle from after it
	close(aGo)
	<-aDone

	st.mu.Lock()
	pool := st.pool
	st.mu.Unlock()
	opts := x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := retiredSVID.Leaf.Verify(opts); err == nil {
		t.Fatal("the bundle read before the retire replaced the one read after it: the retired CA is trusted again")
	}
}

// A certificate returned by GetCertificate stays as it was while SIGHUP
// reloads the keypair (run with -race).
func TestServerTLSGetCertificateDuringReload(t *testing.T) {
	r := newRotatingCA(t)
	certPath, keyPath, caPath := r.writeServerFiles(t.TempDir(), r.ca.BundlePEM())
	st, err := buildServerTLS(certPath, keyPath, caPath, false, r.ca.BundlePEM)
	if err != nil {
		t.Fatal(err)
	}
	getCert := st.config().GetCertificate
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			if err := st.reload(); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		c, err := getCert(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Certificate) == 0 || c.PrivateKey == nil {
			t.Fatal("GetCertificate returned an empty certificate")
		}
	}
}

// issueCA returns a CA certificate for key, signed by parent, or
// self-signed when parent is nil.
func issueCA(t *testing.T, name string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A backend such as aws-pca serves the issuing CA with the root above it.
// Listing the issuing CA in --client-ca must not make the listener trust
// that root, and with it every other CA under the root.
func TestServerTLSDoesNotTakeAParentCAFromTheBundle(t *testing.T) {
	keys := make([]*ecdsa.PrivateKey, 4)
	for i := range keys {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
	}
	root := issueCA(t, "root", keys[0], nil, nil)
	issuing := issueCA(t, "issuing", keys[1], root, keys[0])
	next := issueCA(t, "next issuing", keys[2], root, keys[0])
	alone := issueCA(t, "alone", keys[3], nil, nil)
	renewed := issueCA(t, "alone", keys[3], nil, nil)

	bundle := func(cas ...*x509.Certificate) []byte {
		var out []byte
		for _, c := range cas {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		return out
	}
	for _, tc := range []struct {
		name         string
		file, bundle []byte
		want         []*x509.Certificate
	}{
		{"root in the bundle only", bundle(issuing), bundle(issuing, root), []*x509.Certificate{issuing}},
		{"next issuing CA under the same root", bundle(issuing), bundle(issuing, next, root), []*x509.Certificate{issuing, next}},
		{"root listed in the file", bundle(root), bundle(issuing, root), []*x509.Certificate{issuing, root}},
		{"root renewed with the same key", bundle(alone), bundle(alone, renewed), []*x509.Certificate{alone, renewed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPath, keyPath, caPath := newRotatingCA(t).writeServerFiles(t.TempDir(), tc.file)
			st, err := buildServerTLS(certPath, keyPath, caPath, false, func() []byte { return tc.bundle })
			if err != nil {
				t.Fatal(err)
			}
			want := x509.NewCertPool()
			for _, c := range tc.want {
				want.AddCert(c)
			}
			if _, pool := st.current(); !pool.Equal(want) {
				t.Errorf("client CAs differ from the %d expected", len(tc.want))
			}
		})
	}
}
