package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/federation"
	"github.com/dyokto/omega/internal/server/identity"
)

func TestHasNonEmpty(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want bool
	}{
		{"nil", nil, false},
		{"empty slice", []string{}, false},
		{"single blank", []string{"  "}, false},
		{"empty string", []string{""}, false},
		{"one real value", []string{"https://omega.example.com"}, true},
		{"blank then real", []string{"", "omega"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasNonEmpty(tc.in); got != tc.want {
				t.Errorf("hasNonEmpty(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseFederatePeersRejectsHTTP(t *testing.T) {
	// http:// must be rejected by default: an unauthenticated fetch
	// lets a MITM inject a rogue CA as a trusted federated anchor.
	_, err := parseFederatePeers([]string{"name=omega.beta,url=http://127.0.0.1:18089"}, false)
	if err == nil {
		t.Fatal("expected http:// federation peer to be rejected without --federation-allow-insecure")
	}
	if !strings.Contains(err.Error(), "http://") {
		t.Fatalf("error should call out the http scheme, got: %v", err)
	}
}

func TestParseFederatePeersAllowsHTTPWithInsecureFlag(t *testing.T) {
	peers, err := parseFederatePeers([]string{"name=omega.beta,url=http://127.0.0.1:18089"}, true)
	if err != nil {
		t.Fatalf("http peer should be allowed with the insecure flag: %v", err)
	}
	if len(peers) != 1 || peers[0].URL != "http://127.0.0.1:18089" {
		t.Fatalf("unexpected peers: %+v", peers)
	}
}

func TestParseFederatePeersDefaultsToHTTPSWeb(t *testing.T) {
	peers, err := parseFederatePeers([]string{"name=omega.beta,url=https://omega.beta:8443"}, false)
	if err != nil {
		t.Fatalf("https web peer should parse: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("want 1 peer, got %d", len(peers))
	}
	if peers[0].Profile != federation.ProfileHTTPSWeb {
		t.Fatalf("default profile should be https_web, got %q", peers[0].Profile)
	}
}

func TestParseFederatePeersHTTPSSPIFFE(t *testing.T) {
	spec := "name=omega.beta,url=https://omega.beta:8443,profile=https_spiffe," +
		"endpoint_spiffe_id=spiffe://omega.beta/control-plane,endpoint_bundle=/etc/omega/beta.pem"
	peers, err := parseFederatePeers([]string{spec}, false)
	if err != nil {
		t.Fatalf("https_spiffe peer should parse: %v", err)
	}
	p := peers[0]
	if p.Profile != federation.ProfileHTTPSSPIFFE ||
		p.EndpointSPIFFEID != "spiffe://omega.beta/control-plane" ||
		p.EndpointBundleFile != "/etc/omega/beta.pem" {
		t.Fatalf("unexpected parsed peer: %+v", p)
	}
}

// Repeated url= keys name the peer's bundle endpoints in the order they
// are tried; they share the profile and endpoint parameters.
func TestParseFederatePeersMultipleEndpoints(t *testing.T) {
	spec := "name=omega.beta,url=https://east.beta:8443,url=https://west.beta:8443,profile=https_spiffe," +
		"endpoint_spiffe_id=spiffe://omega.beta/control-plane,endpoint_bundle=/etc/omega/beta.pem,url=https://south.beta:8443"
	peers, err := parseFederatePeers([]string{spec}, false)
	if err != nil {
		t.Fatalf("multi-endpoint peer should parse: %v", err)
	}
	p := peers[0]
	if p.URL != "https://east.beta:8443" || !slices.Equal(p.FallbackURLs, []string{"https://west.beta:8443", "https://south.beta:8443"}) {
		t.Fatalf("unexpected endpoints: %q then %q", p.URL, p.FallbackURLs)
	}
}

func TestParseFederatePeersRejectsBadFallbackURLs(t *testing.T) {
	cases := []struct {
		name, spec string
		insecure   bool
	}{
		{"listed twice", "name=omega.beta,url=https://east.beta:8443,url=https://east.beta:8443", false},
		{"fallback no host", "name=omega.beta,url=https://east.beta:8443,url=https://", false},
		{"fallback with query", "name=omega.beta,url=https://east.beta:8443,url=https://west.beta:8443?x=1", false},
		{"fallback with userinfo", "name=omega.beta,url=https://east.beta:8443,url=https://u:p@west.beta:8443", false},
		{"http fallback without the insecure flag", "name=omega.beta,url=https://east.beta:8443,url=http://west.beta:8080", false},
		{"mixed schemes", "name=omega.beta,url=https://east.beta:8443,url=http://west.beta:8080", true},
		{"http fallback with a pin", "name=omega.beta,url=http://east.beta:8080,url=http://west.beta:8080,endpoint_ca=/etc/ca.pem", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseFederatePeers([]string{tc.spec}, tc.insecure); err == nil {
				t.Fatalf("expected %q to be rejected", tc.spec)
			}
		})
	}
}

func TestParseFederatePeersHTTPSSPIFFERequiresPins(t *testing.T) {
	cases := map[string]string{
		"missing endpoint_spiffe_id": "name=omega.beta,url=https://omega.beta:8443,profile=https_spiffe,endpoint_bundle=/etc/omega/beta.pem",
		"missing endpoint_bundle":    "name=omega.beta,url=https://omega.beta:8443,profile=https_spiffe,endpoint_spiffe_id=spiffe://omega.beta/cp",
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseFederatePeers([]string{spec}, false); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

// endpoint_ca is a web-PKI knob; under https_spiffe verification uses the
// SPIFFE bundle, so endpoint_ca would be silently ignored and must error.
func TestParseFederatePeersRejectsEndpointCAUnderHTTPSSPIFFE(t *testing.T) {
	spec := "name=omega.beta,url=https://omega.beta:8443,profile=https_spiffe," +
		"endpoint_spiffe_id=spiffe://omega.beta/cp,endpoint_bundle=/etc/omega/beta.pem,endpoint_ca=/etc/omega/web.pem"
	if _, err := parseFederatePeers([]string{spec}, false); err == nil {
		t.Fatal("expected endpoint_ca under https_spiffe to be rejected")
	}
}

func TestParseFederatePeersUnknownProfile(t *testing.T) {
	if _, err := parseFederatePeers([]string{"name=omega.beta,url=https://omega.beta:8443,profile=mtls_web"}, false); err == nil {
		t.Fatal("expected unknown profile to be rejected")
	}
}

// Pins under the web-PKI profile are silently ineffective, so supplying
// them with profile=https_web (or default) is a footgun and must error
// rather than quietly verify by web-PKI only.
func TestParseFederatePeersRejectsPinsUnderHTTPSWeb(t *testing.T) {
	cases := map[string]string{
		"spiffe_id under web": "name=omega.beta,url=https://omega.beta:8443,endpoint_spiffe_id=spiffe://omega.beta/cp",
		"bundle under web":    "name=omega.beta,url=https://omega.beta:8443,profile=https_web,endpoint_bundle=/etc/omega/beta.pem",
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseFederatePeers([]string{spec}, false); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

// Peer clients are keyed by trust domain; a duplicate name would
// overwrite the earlier peer's verifying client, so it must be rejected.
// SPIFFE trust domains are case-insensitive, so a mixed-case duplicate
// (Omega.Beta vs omega.beta) must be caught too.
func TestParseFederatePeersRejectsDuplicateName(t *testing.T) {
	specs := []string{
		"name=Omega.Beta,url=https://omega.beta:8443",
		"name=omega.beta,url=https://other.beta:8443",
	}
	if _, err := parseFederatePeers(specs, false); err == nil {
		t.Fatal("expected duplicate peer name (case-insensitive) to be rejected")
	}
}

// A url with no host parses but would fail every background fetch; reject
// it early at config time.
func TestParseFederatePeersRejectsURLWithoutHost(t *testing.T) {
	if _, err := parseFederatePeers([]string{"name=omega.beta,url=https://"}, false); err == nil {
		t.Fatal("expected a url without a host to be rejected")
	}
}

// A query or fragment would corrupt the appended bundle path, so the base
// url must not carry one.
func TestParseFederatePeersRejectsURLWithQueryOrFragment(t *testing.T) {
	for _, spec := range []string{
		"name=omega.beta,url=https://omega.beta:8443?foo=bar",
		"name=omega.beta,url=https://omega.beta:8443#frag",
	} {
		if _, err := parseFederatePeers([]string{spec}, false); err == nil {
			t.Fatalf("expected %q to be rejected", spec)
		}
	}
}

// Enabling --k8s-attest without an audience leaves TokenReview's
// audience check disabled, which lets any pod's default ServiceAccount
// token be replayed. The server must refuse to start in that state.
func TestServerCommandRequiresK8sTokenAudience(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{
		"--k8s-attest",
		"--data-dir", t.TempDir(),
	})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected startup to fail when --k8s-attest is on but no --k8s-token-audience is set")
	}
	if !strings.Contains(err.Error(), "k8s-token-audience") {
		t.Fatalf("error should mention the missing audience flag, got: %v", err)
	}
}

// writeTestKeypair writes a self-signed cert+key PEM pair to dir and
// returns their paths, for exercising buildServerTLS.
func writeTestKeypair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "omega-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// handshakeConfig is the tls.Config a handshake on the listener gets.
func handshakeConfig(t *testing.T, certPath, keyPath, caPath string, optional bool) *tls.Config {
	t.Helper()
	st, err := buildServerTLS(certPath, keyPath, caPath, optional, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	cfg, err := st.config().GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// No TLS flags => nil config => plaintext listener (backward-compatible
// default).
func TestBuildServerTLS_PlaintextDefault(t *testing.T) {
	st, err := buildServerTLS("", "", "", false, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if st != nil {
		t.Fatal("expected nil config (plaintext) when no TLS flags are set")
	}
}

// --client-ca without server TLS is a misconfiguration.
func TestBuildServerTLS_ClientCANeedsServerCert(t *testing.T) {
	dir := t.TempDir()
	caPath, _ := writeTestKeypair(t, dir)
	if _, err := buildServerTLS("", "", caPath, false, nil); err == nil {
		t.Fatal("expected error: --client-ca without --tls-cert/--tls-key")
	}
}

// Server cert + key without --client-ca => TLS, no client-cert
// requirement.
func TestBuildServerTLS_ServerOnly(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestKeypair(t, dir)
	cfg := handshakeConfig(t, certPath, keyPath, "", false)
	if cfg.ClientAuth != tls.NoClientCert || cfg.ClientCAs != nil {
		t.Fatalf("expected server-only TLS with NoClientCert, got %+v", cfg)
	}
}

// Server cert + key + --client-ca => mutual TLS with
// RequireAndVerifyClientCert.
func TestBuildServerTLS_MutualTLS(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestKeypair(t, dir)
	caPath := certPath // any PEM with a cert works as a client CA bundle
	cfg := handshakeConfig(t, certPath, keyPath, caPath, false)
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatalf("expected mutual TLS, got ClientAuth=%v", cfg.ClientAuth)
	}
}

// --require-auth without --client-ca must fail fast at startup: auth has
// nothing to verify client certs against.
func TestServerCommandRequireAuthNeedsClientCA(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--require-auth", "--data-dir", t.TempDir()})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected startup to fail when --require-auth is set without --client-ca")
	}
	if !strings.Contains(err.Error(), "client-ca") {
		t.Fatalf("error should mention --client-ca, got: %v", err)
	}
}

func TestBuildServerTLSClientCertOptional(t *testing.T) {
	if _, err := buildServerTLS("", "", "", true, nil); err == nil {
		t.Fatal("--client-cert-optional without --client-ca must fail")
	}
	dir := t.TempDir()
	certPath, keyPath := writeTestKeypair(t, dir)
	cfg := handshakeConfig(t, certPath, keyPath, certPath, true)
	if cfg.ClientAuth != tls.VerifyClientCertIfGiven || cfg.ClientCAs == nil {
		t.Fatalf("expected optional client certs, got ClientAuth=%v", cfg.ClientAuth)
	}
}

func TestServerCommandClientCertOptionalNeedsRequireAuth(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestKeypair(t, dir)
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--data-dir", t.TempDir(), "--tls-cert", certPath, "--tls-key", keyPath, "--client-ca", certPath, "--client-cert-optional"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--client-cert-optional requires --require-auth") {
		t.Fatalf("want a refusal without --require-auth, got %v", err)
	}
}

// A registered ID-JAG client has no certificate, so with a client CA
// and certificates required it could never reach the token endpoint:
// refuse that at startup instead of advertising private_key_jwt.
func TestServerCommandIDJAGClientNeedsClientCertOptional(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestKeypair(t, dir)
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--data-dir", t.TempDir(), "--tls-cert", certPath, "--tls-key", keyPath, "--client-ca", certPath, "--require-auth",
		"--id-jag-idp", "name=corp,issuer=https://idp.example.com,template=spiffe://omega.local/humans/{idp}/{sub}",
		"--id-jag-client", "client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=" + dir + "/jwks.json"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "registered client authenticates without a client certificate") {
		t.Fatalf("want a refusal without --client-cert-optional, got %v", err)
	}
}

// idp= on --id-jag-client must name a configured --id-jag-idp.
func TestServerCommandIDJAGClientUnknownIDP(t *testing.T) {
	dir := t.TempDir()
	jwks := dir + "/jwks.json"
	src := `{"keys":[{"kty":"EC","crv":"P-256","use":"sig",` +
		`"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",` +
		`"y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`
	if err := os.WriteFile(jwks, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--data-dir", t.TempDir(), "--issuer-url", "https://omega.example.com", "--id-jag-insecure-client-binding",
		"--id-jag-idp", "name=corp,issuer=https://idp.example.com,template=spiffe://omega.local/humans/{idp}/{sub}",
		"--id-jag-client", "client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app,idp=nope,jwks_file=" + jwks})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), `names idp "nope"`) {
		t.Fatalf("want the unknown idp refused, got %v", err)
	}
}

// --ca-backend=gcp-cas without a pool must fail before any credential
// lookup or network call.
func TestServerCommandGCPCASNeedsPool(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--ca-backend", "gcp-cas", "--data-dir", t.TempDir()})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--ca-gcp-cas-pool") {
		t.Fatalf("expected a missing --ca-gcp-cas-pool error, got: %v", err)
	}
}

// The gcp-cas flags reach identity.New: a malformed pool is rejected by
// the backend's own validation, naming the offending value.
func TestServerCommandGCPCASFlagsReachBackend(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--ca-backend", "gcp-cas", "--ca-gcp-cas-pool", "not-a-pool", "--data-dir", t.TempDir()})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "not-a-pool") {
		t.Fatalf("expected the backend to reject the pool name, got: %v", err)
	}
}

// The azure-keyvault flags reach identity.New: a plain-http vault URL
// is refused before any request carries a token.
func TestServerCommandAzureKeyVaultFlags(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{
		"--data-dir", t.TempDir(),
		"--ca-backend", "azure-keyvault",
		"--ca-azure-keyvault-url", "http://myvault.vault.azure.net",
		"--ca-azure-keyvault-key", "omega-ca",
		"--ca-azure-keyvault-key-version", "v1",
		"--ca-azure-keyvault-ca-cert", "ca.pem",
	})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "azure-keyvault") || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("want the vault URL refused, got: %v", err)
	}
}

func TestParseUIProxies(t *testing.T) {
	const proxy = "spiffe://omega.local/platform/ui"
	ok := func(specs ...string) ([]string, error) {
		return parseUIProxies(specs, []string{"spiffe://omega.local/platform/root"}, true, true, identity.SourceBuiltIn)
	}
	got, err := ok(proxy, " "+proxy+" ")
	if err != nil || len(got) != 1 || got[0] != proxy {
		t.Fatalf("parse: %v %v", got, err)
	}
	for name, err := range map[string]error{
		"no require-auth": func() error {
			_, err := parseUIProxies([]string{proxy}, nil, false, true, identity.SourceBuiltIn)
			return err
		}(),
		"no oidc idp": func() error {
			_, err := parseUIProxies([]string{proxy}, nil, true, false, identity.SourceBuiltIn)
			return err
		}(),
		"spire-upstream": func() error {
			_, err := parseUIProxies([]string{proxy}, nil, true, true, identity.SourceSPIREUpstream)
			return err
		}(),
		"not a spiffe id":   func() error { _, err := ok("https://ui.example.com"); return err }(),
		"also a root admin": func() error { _, err := ok("spiffe://omega.local/platform/root"); return err }(),
	} {
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestParseAgentScopes(t *testing.T) {
	lim := api.AgentScopeLimits{TrustDomain: spiffeid.RequireTrustDomainFromString("omega.local")}
	const spec = "agent=spiffe://omega.local/nodes/, ids=spiffe://omega.local/k8s/"
	got, err := parseAgentScopes([]string{spec}, true, identity.SourceBuiltIn, lim)
	if err != nil || len(got) != 1 || got[0].Agent != "spiffe://omega.local/nodes/" || got[0].IDs != "spiffe://omega.local/k8s/" {
		t.Fatalf("parse: %+v %v", got, err)
	}
	for name, err := range map[string]error{
		"no require-auth": func() error {
			_, err := parseAgentScopes([]string{spec}, false, identity.SourceBuiltIn, lim)
			return err
		}(),
		"spire-upstream": func() error {
			_, err := parseAgentScopes([]string{spec}, true, identity.SourceSPIREUpstream, lim)
			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	for _, bad := range []string{
		"agent=spiffe://omega.local/nodes/",
		"ids=spiffe://omega.local/k8s/",
		"agent=spiffe://omega.local/nodes/,ids=spiffe://omega.local/k8s/,ids=spiffe://omega.local/vm/",
		"agent=spiffe://omega.local/nodes/,id=spiffe://omega.local/k8s/",
		"spiffe://omega.local/nodes/=spiffe://omega.local/k8s/",
		"agent=spiffe://omega.local/nodes/,ids=spiffe://omega.local/nodes/n1",
	} {
		if _, err := parseAgentScopes([]string{bad}, true, identity.SourceBuiltIn, lim); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
