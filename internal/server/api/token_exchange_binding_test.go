package api_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
)

func postExchangeWith(t *testing.T, c *http.Client, url string, req api.TokenExchangeRequest) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(req)
	resp, err := c.Post(url+"/v1/token/exchange", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %d %s: %v", resp.StatusCode, raw, err)
	}
	return resp.StatusCode, out
}

// ADR 0013: a key holder cannot turn its bound token into a bearer token
// by exchanging it with itself. A delegated token's holder is its
// client_id, not its sub, so a cert-bound delegated token exchanged by
// that client with an unbound JWT-SVID keeps its cnf.
func TestTokenExchangeSelfExchangeKeepsDelegatedCertBinding(t *testing.T) {
	tca := newTestCA(t)
	env := newJAGEnvWith(t, permitIDJAG, tca)
	agentCert := tca.issue(t, "agent", jagAgent, nil)
	leaf, err := x509.ParseCertificate(agentCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	client := clientWith(tca, &agentCert)
	human := "spiffe://omega.local/humans/alice"
	mint := func(id string, extra map[string]any) string {
		t.Helper()
		s, err := env.ca.IssueJWTSVID(spiffeid.RequireFromString(id), []string{"x"}, 10*time.Minute, extra)
		if err != nil {
			t.Fatalf("mint %s: %v", id, err)
		}
		return s.Token
	}
	thumb := identity.CertThumbprintS256(leaf)

	code, hop1 := postExchangeWith(t, client, env.srv.URL, api.TokenExchangeRequest{
		GrantType:         "urn:ietf:params:oauth:grant-type:token-exchange",
		SubjectToken:      mint(human, nil),
		SubjectTokenType:  "urn:ietf:params:oauth:token-type:jwt",
		ActorToken:        mint(jagAgent, map[string]any{"cnf": map[string]any{"x5t#S256": thumb}}),
		ActorTokenType:    "urn:ietf:params:oauth:token-type:jwt",
		RequestedSPIFFEID: jagAgent,
		Audience:          []string{"tool"},
	})
	if code != http.StatusOK {
		t.Fatalf("hop1: %d %v", code, hop1)
	}

	code, hop2 := postExchangeWith(t, client, env.srv.URL, api.TokenExchangeRequest{
		GrantType:         "urn:ietf:params:oauth:grant-type:token-exchange",
		SubjectToken:      hop1["access_token"].(string),
		SubjectTokenType:  "urn:ietf:params:oauth:token-type:access_token",
		ActorToken:        mint(jagAgent, nil),
		ActorTokenType:    "urn:ietf:params:oauth:token-type:jwt",
		RequestedSPIFFEID: jagAgent,
		Audience:          []string{"tool"},
	})
	if code != http.StatusOK {
		t.Fatalf("self-exchange: %d %v", code, hop2)
	}
	_, claims, err := env.ca.ParseAccessTokenClaims(hop2["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if cnf, _ := claims["cnf"].(map[string]any); cnf["x5t#S256"] != thumb {
		t.Fatalf("self-exchange dropped the cert binding: cnf = %v", claims["cnf"])
	}
}
