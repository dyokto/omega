// client plays the AI agent in the ID-JAG demo: it takes the user's
// ID token from the IdP, exchanges it there for an ID-JAG addressed to
// omega, presents the ID-JAG at omega's token endpoint authenticated by
// its own JWT-SVID, and calls the MCP tool with the delegated token.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

func main() {
	var (
		idpURL       = flag.String("idp-url", "http://127.0.0.1:19100", "IdP base URL")
		omegaURL     = flag.String("omega-url", "http://127.0.0.1:18098", "omega base URL")
		omegaIssuer  = flag.String("omega-issuer", "https://omega.demo.local", "omega's --issuer-url")
		toolURL      = flag.String("tool-url", "http://127.0.0.1:19001/tool/issues", "MCP tool endpoint")
		toolAudience = flag.String("tool-audience", "mcp://github-issue", "resource the agent asks for")
		user         = flag.String("user", "alice", "user who signed in at the IdP")
		agent        = flag.String("agent", "spiffe://omega.local/agents/claude-code", "the agent's SPIFFE ID")
		otherAgent   = flag.String("other-agent", "spiffe://omega.local/agents/other", "an agent the ID-JAG was not issued to")
		clientID     = flag.String("client-id", "claude-code", "the agent's client_id at the IdP")
		clientSecret = flag.String("client-secret", "demo-secret", "the agent's client secret at the IdP")
		password     = flag.String("password", "", "sign in with this password through the IdP's password grant instead of the stand-in /login")
		connectorID  = flag.String("connector-id", "", "connector_id to send with the token exchange (Dex)")
		signingKey   = flag.String("signing-key", "", "authenticate to omega with private_key_jwt as --client-id, signed by this private JWK, instead of a JWT-SVID (a client registered with --id-jag-client)")
		genKey       = flag.String("gen-key", "", "write a new P-256 key to <path>.jwk and its public JWKS to <path>.jwks.json, then exit")
	)
	flag.Parse()

	if *genKey != "" {
		writeKey(*genKey)
		return
	}
	// The agent's credential at omega: its JWT-SVID, or for a registered
	// client a private_key_jwt assertion.
	agentAuth := func() clientAuth {
		if *signingKey != "" {
			return clientAuth{clientAssertionTypeJWTBearer, privateKeyJWT(*signingKey, *clientID, *omegaIssuer)}
		}
		return clientAuth{clientAssertionTypeSPIFFE, clientAssertion(*omegaURL, *agent, *omegaIssuer)}
	}

	var idToken string
	if *password == "" {
		step("1. user signs in at the IdP (SSO stand-in)")
		idToken = mustField(postForm(*idpURL+"/login", url.Values{"user": {*user}}, http.StatusOK), "id_token")
	} else {
		step("1. user signs in at the IdP (password grant)")
		idToken = mustField(postForm(*idpURL+"/token", url.Values{
			"grant_type":    {"password"},
			"username":      {*user},
			"password":      {*password},
			"scope":         {"openid email"},
			"client_id":     {*clientID},
			"client_secret": {*clientSecret},
		}, http.StatusOK), "id_token")
	}

	step("2. agent exchanges the ID token for an ID-JAG addressed to omega")
	exchange := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:id-jag"},
		"subject_token":        {idToken},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:id_token"},
		"audience":             {*omegaIssuer},
		"resource":             {*toolAudience},
		"scope":                {"issues:read"},
		"client_id":            {*clientID},
		"client_secret":        {*clientSecret},
	}
	if *connectorID != "" {
		exchange.Set("connector_id", *connectorID)
	}
	jagResp := postForm(*idpURL+"/token", exchange, http.StatusOK)
	jag := mustField(jagResp, "access_token")
	fmt.Printf("   issued_token_type=%v\n", jagResp["issued_token_type"])

	how := "its JWT-SVID"
	if *signingKey != "" {
		how = "private_key_jwt as " + *clientID
	}
	step("3. agent presents the ID-JAG to omega, authenticated by " + how)
	tokResp := postForm(*omegaURL+"/oauth2/token", grantForm(jag, agentAuth()), http.StatusOK)
	accessToken := mustField(tokResp, "access_token")
	fmt.Printf("   spiffe_id=%v client_id=%v delegation_chain=%v scope=%v\n", tokResp["spiffe_id"], tokResp["client_id"], tokResp["delegation_chain"], tokResp["scope"])

	step("4. agent calls the MCP tool with the delegated token")
	req, _ := http.NewRequest(http.MethodGet, *toolURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := httpClient.Do(req)
	if err != nil {
		log.Fatalf("tool call: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("tool returned %d: %s", resp.StatusCode, body)
	}
	fmt.Printf("   tool response: %s", body)

	step("5. negative: the raw ID token is not accepted as a grant")
	expectError(postForm(*omegaURL+"/oauth2/token", grantForm(idToken, agentAuth()), http.StatusBadRequest), "invalid_grant")

	step("6. negative: another agent cannot redeem this agent's ID-JAG")
	expectError(postForm(*omegaURL+"/oauth2/token", grantForm(jag, clientAuth{clientAssertionTypeSPIFFE, clientAssertion(*omegaURL, *otherAgent, *omegaIssuer)}), http.StatusBadRequest), "invalid_grant")

	fmt.Println("\nOK")
}

const (
	clientAssertionTypeSPIFFE    = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" // #nosec G101 -- URN, not a credential
)

// clientAuth is the agent's client authentication at omega.
type clientAuth struct{ assertionType, assertion string }

func grantForm(assertion string, auth clientAuth) url.Values {
	return url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":             {assertion},
		"client_assertion_type": {auth.assertionType},
		"client_assertion":      {auth.assertion},
	}
}

// privateKeyJWT signs an RFC 7523 §2.2 client assertion for clientID.
func privateKeyJWT(keyFile, clientID, aud string) string {
	raw, err := os.ReadFile(keyFile) // #nosec G304 -- demo key path from a flag
	if err != nil {
		log.Fatalf("signing key: %v", err)
	}
	var key jose.JSONWebKey
	if err := json.Unmarshal(raw, &key); err != nil {
		log.Fatalf("signing key: %v", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		log.Fatalf("signer: %v", err)
	}
	now := time.Now()
	tok, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: clientID, Subject: clientID, Audience: jwt.Audience{aud},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
		ID: fmt.Sprintf("%d", now.UnixNano()),
	}).Serialize()
	if err != nil {
		log.Fatalf("client assertion: %v", err)
	}
	return tok
}

// writeKey creates the key pair a registered client signs with: the
// private JWK for the client and the public JWKS for --id-jag-client.
func writeKey(path string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("keygen: %v", err)
	}
	priv := jose.JSONWebKey{Key: k, KeyID: "demo-1", Algorithm: string(jose.ES256), Use: "sig"}
	for name, v := range map[string]any{path + ".jwk": priv, path + ".jwks.json": jose.JSONWebKeySet{Keys: []jose.JSONWebKey{priv.Public()}}} {
		b, err := json.Marshal(v)
		if err != nil {
			log.Fatalf("keygen: %v", err)
		}
		if err := os.WriteFile(name, b, 0o600); err != nil {
			log.Fatalf("keygen: %v", err)
		}
	}
}

// clientAssertion fetches a short JWT-SVID for id with omega's issuer as
// its audience. A real agent would get it from the SPIFFE Workload API.
func clientAssertion(omegaURL, id, issuer string) string {
	body, _ := json.Marshal(map[string]any{"spiffe_id": id, "audience": []string{issuer}, "ttl_seconds": 60})
	resp, err := httpClient.Post(omegaURL+"/v1/svid/jwt", "application/json", strings.NewReader(string(body)))
	if err != nil {
		log.Fatalf("jwt-svid: %v", err)
	}
	return mustField(decode(resp, http.StatusOK), "token")
}

func postForm(u string, form url.Values, want int) map[string]any {
	resp, err := httpClient.PostForm(u, form)
	if err != nil {
		log.Fatalf("POST %s: %v", u, err)
	}
	return decode(resp, want)
}

func decode(resp *http.Response, want int) map[string]any {
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		log.Fatalf("%s: status %d, want %d: %s", resp.Request.URL, resp.StatusCode, want, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		log.Fatalf("decode %s: %v", raw, err)
	}
	return out
}

func mustField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	if s == "" {
		log.Fatalf("response has no %s: %v", k, m)
	}
	return s
}

func expectError(m map[string]any, code string) {
	if m["error"] != code {
		fmt.Fprintf(os.Stderr, "want error %s, got %v\n", code, m)
		os.Exit(1)
	}
	fmt.Printf("   rejected: %s (%v)\n", code, m["error_description"])
}

func step(s string) { fmt.Println("\n[client] " + s) }
