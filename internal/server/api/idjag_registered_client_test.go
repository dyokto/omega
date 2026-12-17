package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/dyokto/omega/internal/server/api"
)

const jagRegisteredClientID = "ema-app"

// registeredClient is a standard OAuth client with no SPIFFE identity:
// it holds an EC key and proves the client_id with private_key_jwt.
type registeredClient struct {
	key *ecdsa.PrivateKey
	reg api.IDJAGRegisteredClient
}

func newRegisteredClient(t *testing.T) *registeredClient {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: key.Public(), KeyID: "ema-1", Algorithm: string(jose.ES256), Use: "sig"},
	}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	reg, err := api.NewIDJAGRegisteredClient(jagRegisteredClientID, jagAgent, jwks)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	return &registeredClient{key: key, reg: reg}
}

func (c *registeredClient) assertion(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss": jagRegisteredClientID,
		"sub": jagRegisteredClientID,
		"aud": jagOmegaIssuer,
		"jti": fmt.Sprintf("assertion-%d", now.UnixNano()),
		"iat": now.Add(-5 * time.Second).Unix(),
		"exp": now.Add(2 * time.Minute).Unix(),
	}
	if mutate != nil {
		mutate(claims)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       jose.JSONWebKey{Key: c.key, KeyID: "ema-1", Algorithm: string(jose.ES256)},
	}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return tok
}

func (c *registeredClient) form(t *testing.T, env *jagEnv, grantClientID string) url.Values {
	t.Helper()
	claims := env.idp.validClaims()
	claims["client_id"] = grantClientID
	return url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":             {env.idp.sign(t, api.IDJAGTyp, claims)},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {c.assertion(t, nil)},
	}
}

func newRegisteredEnv(t *testing.T) (*jagEnv, *registeredClient) {
	t.Helper()
	client := newRegisteredClient(t)
	env := newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{client.reg})
	return env, client
}

func TestIDJAGRegisteredClientGrant(t *testing.T) {
	env, client := newRegisteredEnv(t)
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %v", resp.StatusCode, body)
	}
	if body["client_id"] != jagRegisteredClientID {
		t.Errorf("client_id = %v, want the registered %q", body["client_id"], jagRegisteredClientID)
	}
	chain, _ := body["delegation_chain"].([]any)
	if len(chain) != 2 || chain[1] != jagAgent {
		t.Errorf("delegation_chain: %v, want the bound SPIFFE ID as actor", chain)
	}
	_, claims, err := env.ca.ParseAccessTokenClaims(body["access_token"].(string))
	if err != nil {
		t.Fatalf("parse issued token: %v", err)
	}
	act, _ := claims["act"].(map[string]any)
	if act["sub"] != jagAgent || claims["client_id"] != jagAgent {
		t.Errorf("act: %v client_id: %v, want the bound SPIFFE ID", act, claims["client_id"])
	}

	events, err := env.store.ListAudit(context.Background(), 0, 10)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var found bool
	for _, ev := range events {
		if ev.Kind == "token.id_jag" && ev.Decision == "allow" && ev.Actor == jagAgent {
			found = true
		}
	}
	if !found {
		t.Errorf("no token.id_jag allow audit row in %+v", events)
	}

	mresp, err := http.Get(env.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	defer mresp.Body.Close()
	var md api.OAuthASMetadata
	if err := json.NewDecoder(mresp.Body).Decode(&md); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var advertised bool
	for _, m := range md.TokenEndpointAuthMethodsSupported {
		if m == "private_key_jwt" {
			advertised = true
		}
	}
	if !advertised {
		t.Errorf("token_endpoint_auth_methods_supported: %v, want private_key_jwt", md.TokenEndpointAuthMethodsSupported)
	}
	// RFC 8414 §2: required once private_key_jwt is listed.
	if len(md.TokenEndpointAuthSigningAlgValues) == 0 {
		t.Errorf("token_endpoint_auth_signing_alg_values_supported is empty")
	}
}

func TestIDJAGRegisteredClientRejections(t *testing.T) {
	env, client := newRegisteredEnv(t)
	cases := []struct {
		name   string
		form   func() url.Values
		status int
		code   string
	}{
		{"grant names another client", func() url.Values {
			return client.form(t, env, "other-app")
		}, http.StatusBadRequest, "invalid_grant"},
		{"grant names the bound SPIFFE ID", func() url.Values {
			return client.form(t, env, jagAgent)
		}, http.StatusBadRequest, "invalid_grant"},
		{"no client auth", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Del("client_assertion")
			f.Del("client_assertion_type")
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"client_id param only", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Del("client_assertion")
			f.Del("client_assertion_type")
			f.Set("client_id", jagRegisteredClientID)
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"unregistered client", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) {
				c["iss"] = "unknown-app"
				c["sub"] = "unknown-app"
			}))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"iss is not sub", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) { c["sub"] = "other-app" }))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"aud is the token endpoint", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) { c["aud"] = jagOmegaIssuer + "/oauth2/token" }))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"aud is an array", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) { c["aud"] = []string{jagOmegaIssuer} }))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"aud is another server", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) { c["aud"] = "https://other.example.com/oauth2/token" }))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"expired assertion", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) {
				c["iat"] = time.Now().Add(-3 * time.Minute).Unix()
				c["exp"] = time.Now().Add(-2 * time.Minute).Unix()
			}))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"not valid yet", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_assertion", client.assertion(t, func(c map[string]any) { c["nbf"] = time.Now().Add(2 * time.Minute).Unix() }))
			return f
		}, http.StatusUnauthorized, "invalid_client"},
		{"client_id param mismatch", func() url.Values {
			f := client.form(t, env, jagRegisteredClientID)
			f.Set("client_id", "other-app")
			return f
		}, http.StatusUnauthorized, "invalid_client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := postToken(t, env.srv.URL, tc.form())
			if resp.StatusCode != tc.status || body["error"] != tc.code {
				t.Fatalf("got %d %v, want %d %s", resp.StatusCode, body, tc.status, tc.code)
			}
		})
	}

	t.Run("wrong signing key", func(t *testing.T) {
		other := newRegisteredClient(t)
		f := client.form(t, env, jagRegisteredClientID)
		f.Set("client_assertion", other.assertion(t, nil))
		resp, body := postToken(t, env.srv.URL, f)
		if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("got %d %v, want 401 invalid_client", resp.StatusCode, body)
		}
	})
}

// An unknown client_id and a bad signature get the same answer, so the
// endpoint does not reveal which client_ids are registered.
func TestIDJAGRegisteredClientErrorsDoNotRevealRegistration(t *testing.T) {
	env, client := newRegisteredEnv(t)
	unknown := client.form(t, env, jagRegisteredClientID)
	unknown.Set("client_assertion", client.assertion(t, func(c map[string]any) {
		c["iss"] = "unknown-app"
		c["sub"] = "unknown-app"
	}))
	badSig := client.form(t, env, jagRegisteredClientID)
	badSig.Set("client_assertion", newRegisteredClient(t).assertion(t, nil))
	_, a := postToken(t, env.srv.URL, unknown)
	_, b := postToken(t, env.srv.URL, badSig)
	if a["error_description"] == nil || a["error_description"] != b["error_description"] {
		t.Fatalf("descriptions differ: %q vs %q", a["error_description"], b["error_description"])
	}
}

// A key registered with an alg is not used to verify another alg.
func TestIDJAGRegisteredClientKeyAlgMustMatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: key.Public(), KeyID: "ema-1", Algorithm: string(jose.ES384), Use: "sig"},
	}})
	reg, err := api.NewIDJAGRegisteredClient(jagRegisteredClientID, jagAgent, jwks)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	client := &registeredClient{key: key, reg: reg}
	env := newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{reg})
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("ES256 assertion against an ES384 key: got %d %v, want 401 invalid_client", resp.StatusCode, body)
	}
}

// A client bound outside the trust domain is refused before its jti is
// spent, so the same assertion gets the same answer twice.
func TestIDJAGRegisteredClientTrustDomainBeforeReplay(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "ema-1", Use: "sig"}}})
	reg, err := api.NewIDJAGRegisteredClient(jagRegisteredClientID, "spiffe://other.example/agents/ema-app", jwks)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	client := &registeredClient{key: key, reg: reg}
	env := newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{reg})
	form := client.form(t, env, jagRegisteredClientID)
	for i := 0; i < 2; i++ {
		resp, body := postToken(t, env.srv.URL, form)
		desc, _ := body["error_description"].(string)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(desc, "trust domain") {
			t.Fatalf("attempt %d: got %d %v, want the trust-domain refusal", i+1, resp.StatusCode, body)
		}
	}
}

// private_key_jwt needs a listener that admits requests without a
// client certificate; when it does not, the method is neither
// advertised nor accepted.
func TestIDJAGPrivateKeyJWTNeedsCertlessListener(t *testing.T) {
	client := newRegisteredClient(t)
	env := newJAGEnvClients(t, permitIDJAG, nil, false, false, []api.IDJAGRegisteredClient{client.reg})
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("got %d %v, want 401 invalid_client", resp.StatusCode, body)
	}
	mresp, err := http.Get(env.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	defer mresp.Body.Close()
	var md api.OAuthASMetadata
	if err := json.NewDecoder(mresp.Body).Decode(&md); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, m := range md.TokenEndpointAuthMethodsSupported {
		if m == "private_key_jwt" {
			t.Errorf("private_key_jwt advertised: %v", md.TokenEndpointAuthMethodsSupported)
		}
	}
	if len(md.TokenEndpointAuthSigningAlgValues) != 0 {
		t.Errorf("signing algs advertised without private_key_jwt: %v", md.TokenEndpointAuthSigningAlgValues)
	}
}

// Cedar sees how the client authenticated and which registered
// client_id it proved, so a policy can tell registered clients apart.
func TestIDJAGRegisteredClientCedarContext(t *testing.T) {
	client := newRegisteredClient(t)
	permitOnly := func(id string) string {
		return `permit (principal, action == Action::"token.id_jag", resource) when { context.client_auth == "private_key_jwt" && context.registered_client_id == "` + id + `" };`
	}
	env := newJAGEnvClients(t, permitOnly(jagRegisteredClientID), nil, false, true, []api.IDJAGRegisteredClient{client.reg})
	if resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID)); resp.StatusCode != http.StatusOK {
		t.Fatalf("matching policy: got %d %v", resp.StatusCode, body)
	}
	env = newJAGEnvClients(t, permitOnly("other-app"), nil, false, true, []api.IDJAGRegisteredClient{client.reg})
	if resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID)); resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("policy for another client: got %d %v, want 400 invalid_grant", resp.StatusCode, body)
	}
}

// The 429 for a client over its jti quota is audited with the
// registered client_id, like every other refusal of that client.
func TestIDJAGRegisteredClientQuotaAudit(t *testing.T) {
	env, client := newRegisteredEnv(t)
	env.api.SetClientAssertionQuotaForTest(1)
	if resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID)); resp.StatusCode != http.StatusOK {
		t.Fatalf("first: got %d %v", resp.StatusCode, body)
	}
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("over quota: got %d %v, want 429", resp.StatusCode, body)
	}
	events, err := env.store.ListAudit(context.Background(), 0, 10)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, ev := range events {
		if ev.Kind == "token.id_jag" && ev.Decision == "deny" {
			var p map[string]any
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatalf("payload: %v", err)
			}
			if p["registered_client_id"] != jagRegisteredClientID {
				t.Fatalf("deny row %v lacks registered_client_id", p)
			}
			return
		}
	}
	t.Fatalf("no deny audit row in %+v", events)
}

func TestWithIDJAGRefusesSharedKeys(t *testing.T) {
	a := newRegisteredClient(t)
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: a.key.Public(), Use: "sig"}}})
	b, err := api.NewIDJAGRegisteredClient("other-app", "spiffe://omega.local/agents/other-app", jwks)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("want a panic for one key under two client_ids")
		}
	}()
	newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{a.reg, b})
}

// The issued token records how the client authenticated and, for a
// registered client, its client_id inside id_jag, while the top-level
// client_id stays the SPIFFE ID that holds the token.
func TestIDJAGRegisteredClientTokenRecordsClientAuth(t *testing.T) {
	env, client := newRegisteredEnv(t)
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %v", resp.StatusCode, body)
	}
	_, claims, err := env.ca.ParseAccessTokenClaims(body["access_token"].(string))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	g, _ := claims["id_jag"].(map[string]any)
	if g["client_auth"] != "private_key_jwt" || g["client_id"] != jagRegisteredClientID || claims["client_id"] != jagAgent {
		t.Fatalf("id_jag %v client_id %v", g, claims["client_id"])
	}
}

// A registration tied to an IdP refuses ID-JAGs from any other.
func TestIDJAGRegisteredClientIDPBinding(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "ema-1", Use: "sig"}}})
	for _, tc := range []struct {
		idp    string
		status int
	}{{"corp", http.StatusOK}, {"elsewhere", http.StatusBadRequest}} {
		reg, err := api.NewIDJAGRegisteredClientForIDP(jagRegisteredClientID, jagAgent, tc.idp, jwks)
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		client := &registeredClient{key: key, reg: reg}
		env := newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{reg})
		resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
		if resp.StatusCode != tc.status {
			t.Fatalf("idp=%s: got %d %v, want %d", tc.idp, resp.StatusCode, body, tc.status)
		}
	}
}

func TestWithIDJAGRefusesDuplicateClientIDs(t *testing.T) {
	a, b := newRegisteredClient(t), newRegisteredClient(t)
	defer func() {
		if recover() == nil {
			t.Fatal("want a panic for a client_id registered twice")
		}
	}()
	newJAGEnvClients(t, permitIDJAG, nil, false, true, []api.IDJAGRegisteredClient{a.reg, b.reg})
}

func TestIDJAGRegisteredClientAssertionIsSingleUse(t *testing.T) {
	env, client := newRegisteredEnv(t)
	form := client.form(t, env, jagRegisteredClientID)
	if resp, body := postToken(t, env.srv.URL, form); resp.StatusCode != http.StatusOK {
		t.Fatalf("first use: got %d %v", resp.StatusCode, body)
	}
	resp, body := postToken(t, env.srv.URL, form)
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("replayed client assertion: got %d %v, want 401 invalid_client", resp.StatusCode, body)
	}
}

func TestIDJAGPrivateKeyJWTOnlyWhenRegistered(t *testing.T) {
	env := newJAGEnv(t, "")
	client := newRegisteredClient(t)
	resp, body := postToken(t, env.srv.URL, client.form(t, env, jagRegisteredClientID))
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("private_key_jwt with no registered clients: got %d %v, want 401 invalid_client", resp.StatusCode, body)
	}
}

func TestNewIDJAGRegisteredClientValidation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	pub, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Use: "sig"}}})
	priv, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "k1"}}})
	cases := []struct {
		name     string
		clientID string
		spiffeID string
		jwks     []byte
	}{
		{"no client_id", "", jagAgent, pub},
		{"pipe in client_id", "ema|app", jagAgent, pub},
		{"spiffe client_id", jagAgent, jagAgent, pub},
		{"bad spiffe_id", "ema-app", "ema-app", pub},
		{"no keys", "ema-app", jagAgent, []byte(`{"keys":[]}`)},
		{"private key", "ema-app", jagAgent, priv},
		{"not json", "ema-app", jagAgent, []byte(`nope`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := api.NewIDJAGRegisteredClient(tc.clientID, tc.spiffeID, tc.jwks); err == nil {
				t.Fatalf("want error")
			}
		})
	}
}
