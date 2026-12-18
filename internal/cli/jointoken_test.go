package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/agent/enroll"
	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

// TestJoinTokenEnrolment runs the whole path against a --require-auth
// server: a root admin creates a token with the CLI, the agent redeems
// it with no client certificate, and then renews over mTLS with the SVID
// it got.
func TestJoinTokenEnrolment(t *testing.T) {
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
	const root, node = "spiffe://omega.local/platform/root", "spiffe://omega.local/nodes/n1"
	srv := httptest.NewUnstartedServer(api.NewServer(store, ca, policy.New()).WithRequireAuth(true).WithDomainRootAdmins([]string{root}).WithJoinTokenIDPrefixes([]string{"spiffe://omega.local/nodes/"}).Handler())
	clientCAs := x509.NewCertPool()
	clientCAs.AppendCertsFromPEM(ca.BundlePEM())
	// Optional client certificates (ADR 0012): the enrolment path is
	// reached without one.
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientCAs: clientCAs, ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	serverCA := filepath.Join(dir, "server-ca.pem")
	if err := os.WriteFile(serverCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	rootCert, rootKey := writeSVID(t, ca, root, dir)

	create := func(cert, key string, args ...string) (string, error) {
		flags := []string{"create", "--server=" + srv.URL, "--server-ca=" + serverCA, "--client-cert=" + cert, "--client-key=" + key}
		return runCmd(t, newJoinTokenCommand(), append(flags, args...)...)
	}
	if _, err := create(rootCert, rootKey); err == nil || !strings.Contains(err.Error(), "--spiffe-id") {
		t.Fatalf("create without --spiffe-id: %v", err)
	}
	if _, err := create(rootCert, rootKey, "--spiffe-id", node, "--ttl", "1500ms"); err == nil {
		t.Fatal("a ttl that is not whole seconds must be refused")
	}
	if _, err := create(rootCert, rootKey, "--spiffe-id", "spiffe://other.example/n"); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("foreign trust domain: %v", err)
	}
	out, err := create(rootCert, rootKey, "--spiffe-id", node, "--ttl", "2m")
	if err != nil {
		t.Fatalf("create: %v %s", err, out)
	}
	var tok api.CreateJoinTokenResponse
	if err := json.Unmarshal([]byte(out), &tok); err != nil || tok.Token == "" || time.Until(tok.ExpiresAt) > 2*time.Minute {
		t.Fatalf("create printed %s (%v)", out, err)
	}
	// A caller that is not a root admin may not.
	nodeCert, nodeKey := writeSVID(t, ca, "spiffe://omega.local/people/bob", t.TempDir())
	if _, err := create(nodeCert, nodeKey, "--spiffe-id", node); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("create as a non-admin: %v", err)
	}

	agentDir := t.TempDir()
	certFile, keyFile := filepath.Join(agentDir, "agent.pem"), filepath.Join(agentDir, "agent.key")
	if _, err := enrollAgent(t.Context(), srv.URL, serverCA, "", "", tok.Token); err == nil || !strings.Contains(err.Error(), "--client-cert") {
		t.Fatalf("enrol without files: %v", err)
	}
	if _, err := enrollAgent(t.Context(), "http://127.0.0.1:1", serverCA, certFile, keyFile, tok.Token); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("enrol over http: %v", err)
	}
	leaf, err := enrollAgent(t.Context(), srv.URL, serverCA, certFile, keyFile, tok.Token)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.URIs[0].String() != node {
		t.Fatalf("enrolled as %v", leaf.URIs)
	}
	// On restart the SVID on disk is used and the spent token is not sent.
	again, err := enrollAgent(t.Context(), srv.URL, serverCA, certFile, keyFile, tok.Token)
	if err != nil || !again.Equal(leaf) {
		t.Fatalf("restart: %v", err)
	}
	// With nothing usable on disk the spent token is refused.
	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollAgent(t.Context(), srv.URL, serverCA, certFile, keyFile, tok.Token); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("spent token: %v", err)
	}

	// Renewal is self-issuance over mTLS with the redeemed SVID.
	out, err = create(rootCert, rootKey, "--spiffe-id", node)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &tok); err != nil {
		t.Fatal(err)
	}
	if leaf, err = enrollAgent(t.Context(), srv.URL, serverCA, certFile, keyFile, tok.Token); err != nil {
		t.Fatal(err)
	}
	rt, err := controlPlaneTransport(srv.URL, serverCA, certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := enroll.Renew(t.Context(), &http.Client{Transport: rt}, srv.URL, node, certFile, keyFile)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if renewed.URIs[0].String() != node || renewed.Equal(leaf) {
		t.Fatalf("renewed %v", renewed.URIs)
	}
	if _, err := enroll.Renew(t.Context(), &http.Client{Transport: rt}, srv.URL, root, certFile, keyFile); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("the agent SVID must not mint another identity: %v", err)
	}

	// An unexpired SVID from another CA does not stand in for the token.
	other, err := identity.LoadOrCreate(filepath.Join(dir, "other-ca"), "other.example")
	if err != nil {
		t.Fatal(err)
	}
	foreignDir := t.TempDir()
	foreignCert, foreignKey := writeSVID(t, other, "spiffe://other.example/nodes/n1", foreignDir)
	if out, err = create(rootCert, rootKey, "--spiffe-id", node); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &tok); err != nil {
		t.Fatal(err)
	}
	got, err := enrollAgent(t.Context(), srv.URL, serverCA, foreignCert, foreignKey, tok.Token)
	if err != nil {
		t.Fatalf("enrol over a foreign SVID: %v", err)
	}
	if got.URIs[0].String() != node {
		t.Fatalf("kept the foreign SVID %v instead of redeeming the token", got.URIs)
	}
}

// writeSVID issues id from ca and writes the pair under dir.
func writeSVID(t *testing.T, ca identity.Authority, id, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(csrDER)
	svid, err := ca.IssueSVID(spiffeid.RequireFromString(id), csr)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	name := strings.ReplaceAll(strings.TrimPrefix(id, "spiffe://"), "/", "_")
	certFile, keyFile := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, svid.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestParseJoinTokenPrefixes(t *testing.T) {
	got, err := parseJoinTokenPrefixes([]string{"spiffe://omega.local/nodes/", " spiffe://omega.local/edge/a/ "}, "omega.local")
	if err != nil || len(got) != 2 || got[0] != "spiffe://omega.local/nodes/" || got[1] != "spiffe://omega.local/edge/a/" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"spiffe://omega.local/nodes", "spiffe://omega.local/", "spiffe://other.example/nodes/", "https://omega.local/nodes/", "spiffe://omega.local//"} {
		if _, err := parseJoinTokenPrefixes([]string{bad}, "omega.local"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReadJoinToken(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	if err := os.WriteFile(file, []byte(" tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flag, file, want string
		ok               bool
	}{
		{"", "", "", true},
		{"tok", "", "tok", true},
		{"", file, "tok", true},
		{"tok", file, "", false},
		{"", empty, "", false},
		{"", filepath.Join(dir, "missing"), "", false},
	} {
		got, err := readJoinToken(tc.flag, tc.file)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("readJoinToken(%q, %q) = %q, %v", tc.flag, tc.file, got, err)
		}
	}
}

// A flag mistake the agent can find on its own must not spend the token.
func TestAgentChecksFlagsBeforeRedeeming(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer srv.Close()
	dir := t.TempDir()
	common := []string{"--server", srv.URL, "--map", "uid=1000,id=spiffe://omega.local/w", "--join-token", "tok",
		"--client-cert", filepath.Join(dir, "a.pem"), "--client-key", filepath.Join(dir, "a.key")}
	for name, extra := range map[string][]string{
		"bundle key without local pdp": {"--policy-bundle-key", "k.pem"},
		"local pdp without bundle key": {"--local-pdp-addr", "127.0.0.1:0"},
		"local pdp without server ca":  {"--local-pdp-addr", "127.0.0.1:0", "--insecure-unsigned-policy-bundles"},
		"token twice":                  {"--join-token-file", filepath.Join(dir, "missing")},
	} {
		if _, err := runCmd(t, newAgentCommand(), append(common, extra...)...); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if hits != 0 {
		t.Fatalf("the control plane was called %d times before the flags were checked", hits)
	}
}
