package attest

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

type iidSigner struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func newIIDSigner(t *testing.T, name string) iidSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{name}},
		NotBefore:             time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2195, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return iidSigner{key: key, cert: cert}
}

type iidDoc struct {
	AccountID   string `json:"accountId"`
	Region      string `json:"region"`
	InstanceID  string `json:"instanceId"`
	ImageID     string `json:"imageId"`
	PendingTime string `json:"pendingTime"`
}

func validIIDDoc() iidDoc {
	return iidDoc{
		AccountID:   "111122223333",
		Region:      "us-east-1",
		InstanceID:  "i-0123456789abcdef0",
		ImageID:     "ami-0123456789abcdef0",
		PendingTime: "2026-12-01T09:00:00Z",
	}
}

type signOpts struct {
	digest []byte // nil = SHA-256
	detach bool
	extra  *iidSigner
}

func (s iidSigner) sign(t *testing.T, doc any, o signOpts) string {
	t.Helper()
	content, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if o.digest != nil {
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA1)
	}
	if err := sd.AddSigner(s.cert, s.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	if o.extra != nil {
		if err := sd.AddSigner(o.extra.cert, o.extra.key, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	if o.detach {
		sd.Detach()
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

var iidNow = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newTestIIDAttestor(t *testing.T, certs map[string]*x509.Certificate, maxAge time.Duration) *AWSIIDAttestor {
	t.Helper()
	a, err := NewAWSIIDAttestor(AWSIIDConfig{
		Certificates: certs,
		Accounts:     []string{"111122223333", "444455556666"},
		MaxAge:       maxAge,
		Now:          func() time.Time { return iidNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The fixture was signed by `openssl smime -sign -md sha256 -nodetach
// -nocerts`, the format AWS's own verification steps read back, so this
// checks the verifier against an independent signer rather than against
// the test's own.
func TestAWSIIDAcceptsOpenSSLSignedFixture(t *testing.T) {
	certPEM, err := os.ReadFile("testdata/aws-iid-test-cert.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile("testdata/aws-iid-test.rsa2048")
	if err != nil {
		t.Fatal(err)
	}
	// The fixture certificate is newer than iidNow.
	a, err := NewAWSIIDAttestor(AWSIIDConfig{
		Certificates: map[string]*x509.Certificate{"us-east-1": cert},
		Accounts:     []string{"111122223333"},
		Now:          func() time.Time { return cert.NotBefore.Add(time.Hour) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"imds body":  string(sig),
		"pem armour": "-----BEGIN PKCS7-----\n" + string(sig) + "-----END PKCS7-----\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := a.Attest(in)
			if err != nil {
				t.Fatal(err)
			}
			want := AWSIIDClaims{
				AccountID: "111122223333", Region: "us-east-1", InstanceID: "i-0123456789abcdef0",
				ImageID: "ami-0123456789abcdef0", InstanceType: "t3.micro", AvailabilityZone: "us-east-1a",
				PendingTime: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
			}
			if *c != want {
				t.Fatalf("claims = %+v, want %+v", *c, want)
			}
		})
	}
	// One byte of the document changed: the digest no longer matches.
	der, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(sig)), ""))
	i := strings.Index(string(der), "111122223333")
	if i < 0 {
		t.Fatal("fixture does not carry the account in clear")
	}
	der[i] = '4'
	if _, err := a.Attest(base64.StdEncoding.EncodeToString(der)); !errors.Is(err, ErrDocumentRejected) {
		t.Fatalf("tampered fixture: %v", err)
	}
}

func TestAWSIIDAttest(t *testing.T) {
	east := newIIDSigner(t, "us-east-1")
	west := newIIDSigner(t, "us-west-2")
	attacker := newIIDSigner(t, "attacker")
	certs := map[string]*x509.Certificate{"us-east-1": east.cert, "us-west-2": west.cert}

	with := func(f func(*iidDoc)) iidDoc {
		d := validIIDDoc()
		f(&d)
		return d
	}
	cases := []struct {
		name    string
		sig     string
		maxAge  time.Duration
		wantErr string
		// signed: the document is from an allowed account, so the error
		// is not ErrDocumentUntrusted and the claims come back with it.
		signed bool
	}{
		{name: "valid", sig: east.sign(t, validIIDDoc(), signOpts{})},
		{name: "valid, other region", sig: west.sign(t, with(func(d *iidDoc) { d.Region = "us-west-2" }), signOpts{})},
		{name: "valid within max age", sig: east.sign(t, validIIDDoc(), signOpts{}), maxAge: 2 * time.Hour},
		// The signer's own certificate rides in the message; it is ignored.
		{name: "signed by another key", sig: attacker.sign(t, validIIDDoc(), signOpts{}), wantErr: "signature"},
		{name: "signed with the other region's key", sig: west.sign(t, validIIDDoc(), signOpts{}), wantErr: "signature"},
		{name: "unconfigured region", sig: east.sign(t, with(func(d *iidDoc) { d.Region = "eu-west-1" }), signOpts{}), wantErr: "not configured"},
		{name: "account not allowed", sig: east.sign(t, with(func(d *iidDoc) { d.AccountID = "999999999999" }), signOpts{}), wantErr: "not allowed"},
		{name: "SHA-1 digest", sig: east.sign(t, validIIDDoc(), signOpts{digest: []byte("sha1")}), wantErr: "want SHA-256"},
		{name: "detached", sig: east.sign(t, validIIDDoc(), signOpts{detach: true}), wantErr: "no document"},
		{name: "two signers", sig: east.sign(t, validIIDDoc(), signOpts{extra: &west}), wantErr: "2 signers"},
		{name: "too old", sig: east.sign(t, validIIDDoc(), signOpts{}), maxAge: 30 * time.Minute, wantErr: "older than", signed: true},
		{name: "pending in the future", sig: east.sign(t, with(func(d *iidDoc) { d.PendingTime = "2026-12-01T11:00:00Z" }), signOpts{}), wantErr: "in the future", signed: true},
		{name: "no instance id", sig: east.sign(t, with(func(d *iidDoc) { d.InstanceID = "" }), signOpts{}), wantErr: "lacks", signed: true},
		{name: "no pending time", sig: east.sign(t, with(func(d *iidDoc) { d.PendingTime = "" }), signOpts{}), wantErr: "decode document"},
		{name: "not json", sig: east.sign(t, "plain", signOpts{}), wantErr: "not JSON"},
		{name: "empty", sig: "  ", wantErr: "empty"},
		{name: "bad base64", sig: "!!!", wantErr: "base64"},
		{name: "wrong pem type", sig: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", wantErr: "PKCS7 block"},
		{name: "not pkcs7", sig: base64.StdEncoding.EncodeToString([]byte("nope")), wantErr: "parse pkcs7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestIIDAttestor(t, certs, tc.maxAge)
			c, err := a.Attest(tc.sig)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if c.InstanceID != "i-0123456789abcdef0" || c.AccountID != "111122223333" {
					t.Fatalf("claims = %+v", c)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error containing %q, got claims %+v", tc.wantErr, c)
			}
			if !errors.Is(err, ErrDocumentRejected) {
				t.Fatalf("error not wrapped as ErrDocumentRejected: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
			if got := errors.Is(err, ErrDocumentUntrusted); got == tc.signed {
				t.Fatalf("errors.Is(err, ErrDocumentUntrusted) = %v for %v", got, err)
			}
			if (c != nil) != tc.signed {
				t.Fatalf("claims = %+v with %v", c, err)
			}
		})
	}
}

// pkcs7's Verify ignores the signer's validity, and the startup check
// does not cover a server that keeps running past NotAfter.
func TestAWSIIDRefusesCertificateOutsideItsValidity(t *testing.T) {
	east := newIIDSigner(t, "us-east-1")
	now := iidNow
	a, err := NewAWSIIDAttestor(AWSIIDConfig{
		Certificates: map[string]*x509.Certificate{"us-east-1": east.cert},
		Accounts:     []string{"111122223333"},
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := east.sign(t, validIIDDoc(), signOpts{})
	if _, err := a.Attest(sig); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{east.cert.NotAfter.Add(time.Second), east.cert.NotBefore.Add(-time.Second)} {
		now = at
		_, err := a.Attest(sig)
		if err == nil || !strings.Contains(err.Error(), "the certificate for region us-east-1 is valid from") {
			t.Fatalf("at %s: want a validity error, got %v", at, err)
		}
		if !errors.Is(err, ErrDocumentRejected) || errors.Is(err, ErrDocumentUntrusted) {
			t.Fatalf("at %s: want a verified rejection, got %v", at, err)
		}
	}
}

func TestNewAWSIIDAttestorValidates(t *testing.T) {
	east := newIIDSigner(t, "us-east-1")
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	expired := *east.cert
	expired.NotAfter = time.Now().Add(-time.Hour)
	cases := []struct {
		name string
		cfg  AWSIIDConfig
	}{
		{"no certificates", AWSIIDConfig{Accounts: []string{"1"}}},
		{"no accounts", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": east.cert}}},
		{"blank account", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": east.cert}, Accounts: []string{" "}}},
		{"empty region", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"": east.cert}, Accounts: []string{"1"}}},
		{"nil certificate", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": nil}, Accounts: []string{"1"}}},
		{"non-RSA certificate", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": {PublicKey: "dsa"}}, Accounts: []string{"1"}}},
		{"expired certificate", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": &expired}, Accounts: []string{"1"}}},
		{"RSA-1024 certificate", AWSIIDConfig{Certificates: map[string]*x509.Certificate{"us-east-1": {PublicKey: &weak.PublicKey}}, Accounts: []string{"1"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAWSIIDAttestor(tc.cfg); err == nil {
				t.Fatal("want error")
			}
		})
	}
	var nilAttestor *AWSIIDAttestor
	if _, err := nilAttestor.Attest("x"); err == nil {
		t.Fatal("nil attestor attested")
	}
	a := newTestIIDAttestor(t, map[string]*x509.Certificate{"us-west-2": east.cert, "us-east-1": east.cert}, 0)
	if got := strings.Join(a.Regions(), ","); got != "us-east-1,us-west-2" {
		t.Fatalf("Regions() = %s", got)
	}
}

func TestRenderAWSIIDSPIFFEID(t *testing.T) {
	c := &AWSIIDClaims{AccountID: "111122223333", Region: "us-east-1", InstanceID: "i-0abc"}
	cases := []struct {
		name, tmpl, want, wantErr string
		claims                    *AWSIIDClaims
	}{
		{name: "all placeholders", tmpl: "spiffe://omega.local/aws/{account_id}/{region}/{instance_id}", claims: c, want: "spiffe://omega.local/aws/111122223333/us-east-1/i-0abc"},
		{name: "no placeholders", tmpl: "spiffe://omega.local/aws/fleet", claims: c, want: "spiffe://omega.local/aws/fleet"},
		{name: "value is not re-expanded", tmpl: "spiffe://omega.local/{instance_id}", claims: &AWSIIDClaims{InstanceID: "{region}", Region: "x"}, want: "spiffe://omega.local/{region}"},
		{name: "slash in value", tmpl: "spiffe://omega.local/{instance_id}", claims: &AWSIIDClaims{InstanceID: "a/b"}, wantErr: "'/'"},
		{name: "control character", tmpl: "spiffe://omega.local/{instance_id}", claims: &AWSIIDClaims{InstanceID: "a\nb"}, wantErr: "control"},
		{name: "empty value", tmpl: "spiffe://omega.local/{region}", claims: &AWSIIDClaims{InstanceID: "i"}, wantErr: "empty"},
		{name: "nil claims", tmpl: "x", wantErr: "nil"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderAWSIIDSPIFFEID(tc.tmpl, tc.claims)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// Nested indefinite-length BER costs the PKCS #7 parser time and memory
// quadratic in its size; an oversized signature is refused before it
// is decoded, and one just under the limit still parses quickly.
func TestAWSIIDRefusesOversizedAndDeeplyNestedInput(t *testing.T) {
	east := newIIDSigner(t, "us-east-1")
	a := newTestIIDAttestor(t, map[string]*x509.Certificate{"us-east-1": east.cert}, 0)
	nested := func(depth int) string {
		var b bytes.Buffer
		for range depth {
			b.Write([]byte{0x30, 0x80})
		}
		b.Write([]byte{0x01, 0x01, 0xFF})
		for range depth {
			b.Write([]byte{0x00, 0x00})
		}
		return base64.StdEncoding.EncodeToString(b.Bytes())
	}
	for _, tc := range []struct {
		name    string
		in      string
		wantErr string
	}{
		{"1 MiB of nesting", nested(196_000), "more than"},
		{"just under the limit", nested((maxRSA2048Len*3/4 - 3) / 4), "parse pkcs7"},
		{"long base64", strings.Repeat("A", maxRSA2048Len+1), "more than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := a.Attest(tc.in)
			if !errors.Is(err, ErrDocumentRejected) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("took %v", d)
			}
		})
	}
}

// An unverified region is quoted in the error, which the caller and the
// logs see, so it is clipped.
func TestAWSIIDClipsUnverifiedValuesInErrors(t *testing.T) {
	east := newIIDSigner(t, "us-east-1")
	a := newTestIIDAttestor(t, map[string]*x509.Certificate{"us-east-1": east.cert}, 0)
	d := validIIDDoc()
	d.Region = strings.Repeat("x", 4000)
	_, err := a.Attest(east.sign(t, d, signOpts{}))
	if !errors.Is(err, ErrDocumentRejected) || len(err.Error()) > 200 {
		t.Fatalf("err (%d bytes) = %.120v", len(err.Error()), err)
	}
}
