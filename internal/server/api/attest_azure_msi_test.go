package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/attest"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/metrics"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

const (
	msiTenant   = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	msiAudience = "api://omega"
	msiObjectID = "5f1c0f3a-1111-4222-8333-944455556666"
)

type msiEnv struct {
	api   *api.Server
	srv   *httptest.Server
	entra *httptest.Server
	store *storage.Store
	key   *rsa.PrivateKey
	down  *atomic.Bool
}

func newMSIEnv(t *testing.T, template string) *msiEnv {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	down := &atomic.Bool{}
	var entra *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{tenant}/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://sts.windows.net/" + r.PathValue("tenant") + "/", "jwks_uri": entra.URL + "/keys"})
	})
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": entra.URL + "/" + r.PathValue("tenant") + "/v2.0", "jwks_uri": entra.URL + "/keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	entra = httptest.NewServer(mux)
	t.Cleanup(entra.Close)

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
	a, err := attest.NewAzureMSIAttestor(attest.AzureMSIConfig{
		Tenants:    []string{msiTenant},
		Audiences:  []string{msiAudience},
		Authority:  entra.URL,
		HTTPClient: entra.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	as := api.NewServer(store, ca, policy.New()).WithAzureMSIAttestor(a, template)
	srv := httptest.NewServer(as.Handler())
	t.Cleanup(srv.Close)
	return &msiEnv{api: as, srv: srv, entra: entra, store: store, key: key, down: down}
}

func (e *msiEnv) token(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"aud":       msiAudience,
		"iss":       "https://sts.windows.net/" + msiTenant + "/",
		"iat":       time.Now().Add(-time.Minute).Unix(),
		"nbf":       time.Now().Add(-time.Minute).Unix(),
		"exp":       time.Now().Add(time.Hour).Unix(),
		"tid":       msiTenant,
		"oid":       msiObjectID,
		"sub":       msiObjectID,
		"idtyp":     "app",
		"xms_mirid": "/subscriptions/sub-1/resourcegroups/rg-web/providers/Microsoft.ManagedIdentity/userAssignedIdentities/web-id",
	}
	if edit != nil {
		edit(claims)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: e.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func postAzureMSI(t *testing.T, url string, req api.AzureMSIAttestRequest) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(req)
	resp, err := http.Post(url+"/v1/attest/azure-msi", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestAttestAzureMSI(t *testing.T) {
	cases := []struct {
		name       string
		template   string
		edit       func(map[string]any)
		csr        string
		down       bool
		wantStatus int
		wantID     string
		wantAudit  string
		// untrusted: not shown to come from an allowed tenant, so
		// counted in omega_attest_refusals_unaudited_total and not
		// audited.
		untrusted bool
	}{
		{name: "object id", template: "spiffe://omega.local/azure/{tenant_id}/{object_id}", wantStatus: http.StatusOK,
			wantID: "spiffe://omega.local/azure/" + msiTenant + "/" + msiObjectID, wantAudit: "ok"},
		{name: "resource", template: "spiffe://omega.local/azure/{subscription_id}/{resource_group}/{resource_provider}/{resource_type}/{resource_name}", wantStatus: http.StatusOK,
			wantID: "spiffe://omega.local/azure/sub-1/rg-web/microsoft.managedidentity/userassignedidentities/web-id", wantAudit: "ok"},
		{name: "wrong audience", template: "spiffe://omega.local/azure/{object_id}", edit: func(c map[string]any) { c["aud"] = "https://management.azure.com/" },
			wantStatus: http.StatusUnauthorized, wantAudit: "deny"},
		{name: "tenant not allowed", template: "spiffe://omega.local/azure/{object_id}", edit: func(c map[string]any) { c["tid"] = "00000000-0000-4000-8000-0000000000ff" },
			wantStatus: http.StatusUnauthorized, untrusted: true},
		{name: "service principal token", template: "spiffe://omega.local/azure/{object_id}", edit: func(c map[string]any) { delete(c, "xms_mirid"); delete(c, "idtyp") },
			wantStatus: http.StatusUnauthorized, wantAudit: "deny"},
		{name: "resource template with a child resource ID", template: "spiffe://omega.local/azure/{resource_group}/{object_id}", edit: func(c map[string]any) {
			c["xms_mirid"] = "/subscriptions/sub-1/resourcegroups/rg-web/providers/Microsoft.Web/sites/app/slots/staging"
		},
			wantStatus: http.StatusBadRequest, wantAudit: "deny"},
		{name: "template outside the trust domain", template: "spiffe://elsewhere.example/{object_id}", wantStatus: http.StatusBadRequest, wantAudit: "deny"},
		{name: "bad csr", template: "spiffe://omega.local/azure/{object_id}", csr: "nope", wantStatus: http.StatusBadRequest, wantAudit: "deny"},
		{name: "entra unreachable", template: "spiffe://omega.local/azure/{object_id}", down: true, wantStatus: http.StatusBadGateway},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newMSIEnv(t, tc.template)
			env.down.Store(tc.down)
			csr := tc.csr
			if csr == "" {
				csr = attestCSR(t)
			}
			unaudited := metrics.AttestRefusalsUnaudited.WithLabelValues("azure_msi")
			before := testutil.ToFloat64(unaudited)
			status, raw := postAzureMSI(t, env.srv.URL, api.AzureMSIAttestRequest{Token: env.token(t, tc.edit), CSR: csr})
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", status, tc.wantStatus, raw)
			}
			if tc.wantID != "" {
				var out api.AzureMSIAttestResponse
				if err := json.Unmarshal(raw, &out); err != nil {
					t.Fatal(err)
				}
				if out.SPIFFEID != tc.wantID || !strings.Contains(out.SVID, "BEGIN CERTIFICATE") {
					t.Fatalf("response = %+v", out)
				}
			}
			if got := strings.Join(auditDecisions(t, env.store, "attest.azure_msi"), ","); got != tc.wantAudit {
				t.Fatalf("audit = %q, want %q", got, tc.wantAudit)
			}
			if got, want := testutil.ToFloat64(unaudited)-before, map[bool]float64{true: 1}[tc.untrusted]; got != want {
				t.Fatalf("omega_attest_refusals_unaudited_total grew by %v, want %v", got, want)
			}
		})
	}
}

// A looped token from an allowed tenant gets one deny row a minute; the
// rest are counted.
func TestAttestAzureMSILimitsDenyRowsPerIdentity(t *testing.T) {
	env := newMSIEnv(t, "spiffe://omega.local/azure/{object_id}")
	tok := env.token(t, func(c map[string]any) { c["aud"] = "https://management.azure.com/" })
	unaudited := metrics.AttestRefusalsUnaudited.WithLabelValues("azure_msi")
	before := testutil.ToFloat64(unaudited)
	for range 3 {
		if status, raw := postAzureMSI(t, env.srv.URL, api.AzureMSIAttestRequest{Token: tok, CSR: attestCSR(t)}); status != http.StatusUnauthorized {
			t.Fatalf("status = %d (%s)", status, raw)
		}
	}
	if got := strings.Join(auditDecisions(t, env.store, "attest.azure_msi"), ","); got != "deny" {
		t.Fatalf("audit = %q, want one deny", got)
	}
	if got := testutil.ToFloat64(unaudited) - before; got != 2 {
		t.Fatalf("omega_attest_refusals_unaudited_total grew by %v, want 2", got)
	}
}

// An enrollment whose audit record cannot be written is not handed out.
func TestAttestAzureMSIFailsClosedWhenAuditFails(t *testing.T) {
	env := newMSIEnv(t, "spiffe://omega.local/azure/{object_id}")
	env.api.FailAuditForTest("attest.azure_msi")
	issued := metrics.SVIDIssued.WithLabelValues("x509")
	before := testutil.ToFloat64(issued)
	status, raw := postAzureMSI(t, env.srv.URL, api.AzureMSIAttestRequest{Token: env.token(t, nil), CSR: attestCSR(t)})
	if status != http.StatusInternalServerError || strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		t.Fatalf("audit down: %d %s", status, raw)
	}
	if got := testutil.ToFloat64(issued) - before; got != 0 {
		t.Fatalf("omega_svid_issued_total grew by %v for an SVID that was not handed out", got)
	}
}

func TestAttestAzureMSIReturns404WhenNotConfigured(t *testing.T) {
	srv := newTestServer(t)
	if status, _ := postAzureMSI(t, srv.URL, api.AzureMSIAttestRequest{Token: "x"}); status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", status)
	}
}

// A deny row that cannot be written is not lost: the next refusal is
// audited at once and counts it.
func TestAttestAzureMSIKeepsAnUnwrittenDenyRowForTheNext(t *testing.T) {
	env := newMSIEnv(t, "spiffe://omega.local/azure/{object_id}")
	tok := env.token(t, func(c map[string]any) { c["aud"] = "https://management.azure.com/" })
	env.api.FailAuditForTest("attest.azure_msi")
	if status, _ := postAzureMSI(t, env.srv.URL, api.AzureMSIAttestRequest{Token: tok, CSR: attestCSR(t)}); status != http.StatusUnauthorized {
		t.Fatalf("audit down: %d", status)
	}
	env.api.FailAuditForTest("none")
	if status, _ := postAzureMSI(t, env.srv.URL, api.AzureMSIAttestRequest{Token: tok, CSR: attestCSR(t)}); status != http.StatusUnauthorized {
		t.Fatalf("audit back: %d", status)
	}
	events, err := env.store.ListAudit(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	for _, ev := range events {
		if ev.Kind == "attest.azure_msi" {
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
