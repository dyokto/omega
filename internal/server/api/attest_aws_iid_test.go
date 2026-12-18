package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/smallstep/pkcs7"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/attest"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/metrics"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

type awsRegionKey struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func newAWSRegionKey(t *testing.T) awsRegionKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"test region"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return awsRegionKey{key: key, cert: cert}
}

func (k awsRegionKey) signIID(t *testing.T, instanceID string, pending time.Time) string {
	t.Helper()
	doc, _ := json.Marshal(map[string]any{
		"accountId":   "111122223333",
		"region":      "us-east-1",
		"instanceId":  instanceID,
		"imageId":     "ami-0abc",
		"pendingTime": pending.UTC().Format(time.RFC3339),
	})
	sd, err := pkcs7.NewSignedData(doc)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(k.cert, k.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func newAWSIIDServer(t *testing.T, region awsRegionKey, template string) (*httptest.Server, *storage.Store) {
	t.Helper()
	return newAWSIIDServerWith(t, region, template, nil)
}

// failingCA fails IssueSVID while fail is set, as an unreachable
// upstream issuer would.
type failingCA struct {
	identity.Authority
	fail *atomic.Bool
}

func (c failingCA) IssueSVID(id spiffeid.ID, csr *x509.CertificateRequest) (*identity.SVID, error) {
	if c.fail.Load() {
		return nil, errors.New("upstream issuer unavailable")
	}
	return c.Authority.IssueSVID(id, csr)
}

func newAWSIIDServerWith(t *testing.T, region awsRegionKey, template string, fail *atomic.Bool) (*httptest.Server, *storage.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "omega.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	disk, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
	if err != nil {
		t.Fatal(err)
	}
	ca := identity.Authority(disk)
	if fail != nil {
		ca = failingCA{Authority: disk, fail: fail}
	}
	a, err := attest.NewAWSIIDAttestor(attest.AWSIIDConfig{
		Certificates: map[string]*x509.Certificate{"us-east-1": region.cert},
		Accounts:     []string{"111122223333"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(store, ca, policy.New()).WithAWSIIDAttestor(a, template).Handler())
	t.Cleanup(srv.Close)
	return srv, store
}

func attestCSR(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func postAWSIID(t *testing.T, url string, req api.AWSIIDAttestRequest) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := http.Post(url+"/v1/attest/aws-iid", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func auditDecisions(t *testing.T, store *storage.Store, kind string) []string {
	t.Helper()
	events, err := store.ListAudit(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev.Decision)
		}
	}
	return out
}

func TestAttestAWSIIDIssuesOncePerDocument(t *testing.T) {
	region := newAWSRegionKey(t)
	srv, store := newAWSIIDServer(t, region, "spiffe://omega.local/aws/{account_id}/{region}/{instance_id}")
	launched := time.Now().Add(-time.Hour)
	doc := region.signIID(t, "i-0abc", launched)

	status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)})
	if status != http.StatusOK {
		t.Fatalf("first attestation: %d %s", status, raw)
	}
	var out api.AWSIIDAttestResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.SPIFFEID != "spiffe://omega.local/aws/111122223333/us-east-1/i-0abc" {
		t.Fatalf("spiffe_id = %q", out.SPIFFEID)
	}
	block, _ := pem.Decode([]byte(out.SVID))
	if block == nil {
		t.Fatalf("svid is not PEM: %q", out.SVID)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != out.SPIFFEID {
		t.Fatalf("leaf URI SANs = %v", leaf.URIs)
	}

	// The same document again, with a fresh key: refused.
	status, raw = postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)})
	if status != http.StatusUnauthorized || !strings.Contains(string(raw), "already enrolled") {
		t.Fatalf("replay: %d %s", status, raw)
	}
	// An older document for the same instance: refused. It is the
	// instance's second refusal within a minute, so it is counted rather
	// than audited.
	unaudited := metrics.AttestRefusalsUnaudited.WithLabelValues("aws_iid")
	before := testutil.ToFloat64(unaudited)
	status, _ = postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: region.signIID(t, "i-0abc", launched.Add(-time.Hour)), CSR: attestCSR(t)})
	if status != http.StatusUnauthorized {
		t.Fatalf("older document: %d", status)
	}
	if got := testutil.ToFloat64(unaudited) - before; got != 1 {
		t.Fatalf("omega_attest_refusals_unaudited_total grew by %v, want 1", got)
	}
	// After a stop and start the instance has a new pendingTime.
	status, raw = postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: region.signIID(t, "i-0abc", launched.Add(30*time.Minute)), CSR: attestCSR(t)})
	if status != http.StatusOK {
		t.Fatalf("newer document: %d %s", status, raw)
	}

	if got := strings.Join(auditDecisions(t, store, "attest.aws_iid"), ","); got != "ok,deny,ok" {
		t.Fatalf("audit decisions = %s", got)
	}
}

func TestAttestAWSIIDRejections(t *testing.T) {
	region := newAWSRegionKey(t)
	other := newAWSRegionKey(t)
	cases := []struct {
		name       string
		template   string
		req        func(t *testing.T) api.AWSIIDAttestRequest
		wantStatus int
		wantAudit  string
		// untrusted: not shown to come from an allowed account, so
		// counted in omega_attest_refusals_unaudited_total and not
		// audited.
		untrusted bool
	}{
		{
			name:     "signed by another key",
			template: "spiffe://omega.local/aws/{instance_id}",
			req: func(t *testing.T) api.AWSIIDAttestRequest {
				return api.AWSIIDAttestRequest{RSA2048: other.signIID(t, "i-1", time.Now()), CSR: attestCSR(t)}
			},
			wantStatus: http.StatusUnauthorized,
			untrusted:  true,
		},
		{
			name:     "garbage",
			template: "spiffe://omega.local/aws/{instance_id}",
			req: func(t *testing.T) api.AWSIIDAttestRequest {
				return api.AWSIIDAttestRequest{RSA2048: "abc", CSR: attestCSR(t)}
			},
			wantStatus: http.StatusUnauthorized,
			untrusted:  true,
		},
		{
			name:     "signed, pending in the future",
			template: "spiffe://omega.local/aws/{instance_id}",
			req: func(t *testing.T) api.AWSIIDAttestRequest {
				return api.AWSIIDAttestRequest{RSA2048: region.signIID(t, "i-1", time.Now().Add(time.Hour)), CSR: attestCSR(t)}
			},
			wantStatus: http.StatusUnauthorized,
			wantAudit:  "deny",
		},
		{
			name:     "template outside the trust domain",
			template: "spiffe://elsewhere.example/aws/{instance_id}",
			req: func(t *testing.T) api.AWSIIDAttestRequest {
				return api.AWSIIDAttestRequest{RSA2048: region.signIID(t, "i-1", time.Now()), CSR: attestCSR(t)}
			},
			wantStatus: http.StatusBadRequest,
			wantAudit:  "deny",
		},
		{
			name:     "bad csr",
			template: "spiffe://omega.local/aws/{instance_id}",
			req: func(t *testing.T) api.AWSIIDAttestRequest {
				return api.AWSIIDAttestRequest{RSA2048: region.signIID(t, "i-1", time.Now()), CSR: "nope"}
			},
			wantStatus: http.StatusBadRequest,
			wantAudit:  "deny",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, store := newAWSIIDServer(t, region, tc.template)
			unaudited := metrics.AttestRefusalsUnaudited.WithLabelValues("aws_iid")
			before := testutil.ToFloat64(unaudited)
			status, raw := postAWSIID(t, srv.URL, tc.req(t))
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", status, tc.wantStatus, raw)
			}
			if got := strings.Join(auditDecisions(t, store, "attest.aws_iid"), ","); got != tc.wantAudit {
				t.Fatalf("audit = %q, want %q", got, tc.wantAudit)
			}
			if got, want := testutil.ToFloat64(unaudited)-before, map[bool]float64{true: 1}[tc.untrusted]; got != want {
				t.Fatalf("omega_attest_refusals_unaudited_total grew by %v, want %v", got, want)
			}
		})
	}
}

// A document that failed before the claim (bad CSR) is not spent.
func TestAttestAWSIIDBadCSRDoesNotSpendDocument(t *testing.T) {
	region := newAWSRegionKey(t)
	srv, _ := newAWSIIDServer(t, region, "spiffe://omega.local/aws/{instance_id}")
	doc := region.signIID(t, "i-1", time.Now().Add(-time.Minute))
	if status, _ := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: "nope"}); status != http.StatusBadRequest {
		t.Fatalf("bad csr: %d", status)
	}
	if status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)}); status != http.StatusOK {
		t.Fatalf("retry: %d %s", status, raw)
	}
}

// A failed issuance releases the claim, so the same document works once
// the CA is back.
func TestAttestAWSIIDReleasesClaimWhenIssuanceFails(t *testing.T) {
	region := newAWSRegionKey(t)
	fail := &atomic.Bool{}
	fail.Store(true)
	srv, store := newAWSIIDServerWith(t, region, "spiffe://omega.local/aws/{instance_id}", fail)
	doc := region.signIID(t, "i-1", time.Now().Add(-time.Minute))
	if status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)}); status != http.StatusBadGateway {
		t.Fatalf("CA down: %d %s", status, raw)
	}
	if got := strings.Join(auditDecisions(t, store, "attest.aws_iid"), ","); got != "deny" {
		t.Fatalf("audit after CA failure = %q, want deny", got)
	}
	fail.Store(false)
	if status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)}); status != http.StatusOK {
		t.Fatalf("CA back: %d %s", status, raw)
	}
	if status, _ := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)}); status != http.StatusUnauthorized {
		t.Fatalf("replay after success: %d", status)
	}
}

// An enrollment whose audit record cannot be written is not handed out,
// and the claim is released so the instance can retry.
func TestAttestAWSIIDFailsClosedWhenAuditFails(t *testing.T) {
	region := newAWSRegionKey(t)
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
	a, err := attest.NewAWSIIDAttestor(attest.AWSIIDConfig{
		Certificates: map[string]*x509.Certificate{"us-east-1": region.cert},
		Accounts:     []string{"111122223333"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := api.NewServer(store, ca, policy.New()).WithAWSIIDAttestor(a, "spiffe://omega.local/aws/{instance_id}")
	s.FailAuditForTest("attest.aws_iid")
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	doc := region.signIID(t, "i-1", time.Now().Add(-time.Minute))
	issued := metrics.SVIDIssued.WithLabelValues("x509")
	before := testutil.ToFloat64(issued)
	status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)})
	if status != http.StatusInternalServerError || strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		t.Fatalf("audit down: %d %s", status, raw)
	}
	if got := testutil.ToFloat64(issued) - before; got != 0 {
		t.Fatalf("omega_svid_issued_total grew by %v for an SVID that was not handed out", got)
	}
	s.FailAuditForTest("none")
	if status, raw := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: attestCSR(t)}); status != http.StatusOK {
		t.Fatalf("audit back: %d %s", status, raw)
	}
}

func TestAttestAWSIIDReturns404WhenNotConfigured(t *testing.T) {
	srv := newTestServer(t)
	if status, _ := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: "x"}); status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", status)
	}
}

// A deny row that cannot be written is not lost: the next refusal is
// audited at once and counts it.
func TestAttestAWSIIDKeepsAnUnwrittenDenyRowForTheNext(t *testing.T) {
	region := newAWSRegionKey(t)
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
	a, err := attest.NewAWSIIDAttestor(attest.AWSIIDConfig{
		Certificates: map[string]*x509.Certificate{"us-east-1": region.cert},
		Accounts:     []string{"111122223333"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := api.NewServer(store, ca, policy.New()).WithAWSIIDAttestor(a, "spiffe://omega.local/aws/{instance_id}")
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	doc := region.signIID(t, "i-1", time.Now().Add(-time.Minute))
	s.FailAuditForTest("attest.aws_iid")
	if status, _ := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: "nope"}); status != http.StatusBadRequest {
		t.Fatalf("bad csr, audit down: %d", status)
	}
	s.FailAuditForTest("none")
	if status, _ := postAWSIID(t, srv.URL, api.AWSIIDAttestRequest{RSA2048: doc, CSR: "nope"}); status != http.StatusBadRequest {
		t.Fatalf("bad csr, audit back: %d", status)
	}
	events, err := store.ListAudit(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	for _, ev := range events {
		if ev.Kind == "attest.aws_iid" {
			var p map[string]any
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, p)
		}
	}
	if len(rows) != 1 || rows[0]["suppressed"] != float64(1) {
		t.Fatalf("deny rows = %v, want one with suppressed=1", rows)
	}
}
