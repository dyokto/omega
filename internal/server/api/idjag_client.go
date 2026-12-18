package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Registered ID-JAG clients: a standard OAuth client_id, bound by the
// operator to one SPIFFE ID in omega's trust domain, authenticating
// with private_key_jwt (RFC 7523 §2.2). This is the path for a client
// that has no SPIFFE identity of its own, such as an MCP
// enterprise-managed authorization client. There is no client_secret
// and no dynamic registration: the client_id to key binding is fixed
// in configuration, so naming a client_id proves nothing on its own.
const (
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" // #nosec G101 -- client-assertion-type URN
	authMethodPrivateKeyJWT      = "private_key_jwt"
)

// IDJAGRegisteredClient is one pre-registered client. SPIFFEID is the
// identity omega issues tokens for; ClientID is the identifier the
// IdP puts in the ID-JAG and the client proves with private_key_jwt.
type IDJAGRegisteredClient struct {
	ClientID string
	SPIFFEID spiffeid.ID
	// IDP, when set, is the only --id-jag-idp whose ID-JAGs this client
	// may redeem.
	IDP  string
	keys []jose.JSONWebKey
}

// KeyThumbprints returns the RFC 7638 SHA-256 thumbprint of each
// registered key, so a caller can refuse one key under two client_ids.
func (c IDJAGRegisteredClient) KeyThumbprints() []string {
	out := make([]string, 0, len(c.keys))
	for _, k := range c.keys {
		tp, err := k.Thumbprint(crypto.SHA256)
		if err != nil {
			continue // NewIDJAGRegisteredClient already computed it
		}
		out = append(out, base64.RawURLEncoding.EncodeToString(tp))
	}
	return out
}

// NewIDJAGRegisteredClient validates one registration. jwks is the
// client's public key set as JSON; private keys are refused so an
// operator cannot paste the wrong half of a key pair into config.
func NewIDJAGRegisteredClient(clientID, spiffeID string, jwks []byte) (IDJAGRegisteredClient, error) {
	return NewIDJAGRegisteredClientForIDP(clientID, spiffeID, "", jwks)
}

// NewIDJAGRegisteredClientForIDP is NewIDJAGRegisteredClient for a
// client that may redeem ID-JAGs only from the named IdP; an empty idp
// accepts any trusted IdP.
func NewIDJAGRegisteredClientForIDP(clientID, spiffeID, idp string, jwks []byte) (IDJAGRegisteredClient, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return IDJAGRegisteredClient{}, errors.New("client_id is required")
	}
	// The replay cache keys a jti by owner|jti, so a '|' in a client_id
	// could make two clients' keys collide.
	if strings.ContainsRune(clientID, '|') {
		return IDJAGRegisteredClient{}, fmt.Errorf("client_id %q must not contain '|'", clientID)
	}
	if strings.HasPrefix(clientID, "spiffe://") {
		return IDJAGRegisteredClient{}, fmt.Errorf("client_id %q is a SPIFFE ID; SPIFFE clients authenticate with spiffe_x509 or spiffe_jwt and need no registration", clientID)
	}
	id, err := spiffeid.FromString(strings.TrimSpace(spiffeID))
	if err != nil {
		return IDJAGRegisteredClient{}, fmt.Errorf("spiffe_id: %w", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwks, &set); err != nil {
		return IDJAGRegisteredClient{}, fmt.Errorf("jwks: %w", err)
	}
	if len(set.Keys) == 0 {
		return IDJAGRegisteredClient{}, errors.New("jwks has no keys")
	}
	for _, k := range set.Keys {
		if !k.IsPublic() {
			return IDJAGRegisteredClient{}, fmt.Errorf("jwks key %q is not a public key", k.KeyID)
		}
		if k.Use != "" && k.Use != "sig" {
			return IDJAGRegisteredClient{}, fmt.Errorf("jwks key %q has use %q, want sig", k.KeyID, k.Use)
		}
		if k.Algorithm != "" && !isClientAssertionAlg(k.Algorithm) {
			return IDJAGRegisteredClient{}, fmt.Errorf("jwks key %q has algorithm %q, want an asymmetric signing algorithm", k.KeyID, k.Algorithm)
		}
		if _, err := k.Thumbprint(crypto.SHA256); err != nil {
			return IDJAGRegisteredClient{}, fmt.Errorf("jwks key %q: %w", k.KeyID, err)
		}
	}
	return IDJAGRegisteredClient{ClientID: clientID, SPIFFEID: id, IDP: strings.TrimSpace(idp), keys: set.Keys}, nil
}

func isClientAssertionAlg(alg string) bool {
	for _, a := range dpopAlgs {
		if string(a) == alg {
			return true
		}
	}
	return false
}

// errRegisteredClientAuth is the one answer for an unknown client_id
// and for a signature that does not verify, so the endpoint does not
// tell a caller which client_ids are registered.
const errRegisteredClientAuth = "client_assertion is not valid for a registered client"

// unknownClientKey is verified against on a client_id miss, so an
// unknown client_id costs the same signature check as a known one and
// response time does not tell them apart either.
var unknownClientKey = func() *ecdsa.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &k.PublicKey
}()

// authenticateRegisteredClient verifies a private_key_jwt client
// assertion. The assertion's iss and sub name the client_id; the
// signature must verify against the keys registered for that
// client_id, aud must be omega's issuer as a single string
// (rfc7523bis), and the assertion is single use, like a spiffe_jwt
// one.
func (s *Server) authenticateRegisteredClient(form url.Values, issuer string) (IDJAGRegisteredClient, *oauthError) {
	assertion := form.Get("client_assertion")
	if assertion == "" {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion is required")
	}
	jws, err := jose.ParseSignedCompact(assertion, dpopAlgs)
	if err != nil {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion: %s", err)
	}
	// Read iss/sub before verification only to find the registration;
	// nothing is trusted until the signature checks out below.
	var unverified map[string]any
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &unverified); err != nil {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion claims: %s", err)
	}
	iss, _ := unverified["iss"].(string)
	sub, _ := unverified["sub"].(string)
	if iss == "" || iss != sub {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion iss and sub must both be the client_id")
	}
	if cid := form.Get("client_id"); cid != "" && cid != iss {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_id %q does not match the client_assertion iss %q", cid, iss)
	}
	client, ok := s.idJAGClients[iss]
	if !ok {
		_, _ = jws.Verify(unknownClientKey)
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", errRegisteredClientAuth)
	}

	hdr := jws.Signatures[0].Header
	var payload []byte
	for _, k := range client.keys {
		if hdr.KeyID != "" && k.KeyID != "" && hdr.KeyID != k.KeyID {
			continue
		}
		// A key registered for one algorithm is not used with another.
		if k.Algorithm != "" && k.Algorithm != hdr.Algorithm {
			continue
		}
		if payload, err = jws.Verify(k.Key); err == nil {
			break
		}
	}
	if payload == nil {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", errRegisteredClientAuth)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion claims: %s", err)
	}
	now := time.Now()
	exp, okExp := claimExpiry(claims)
	iat, okIat := claimNumericDate(claims, "iat")
	if !okExp || !okIat {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion must carry iat and exp")
	}
	if !now.Before(exp) {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion has expired")
	}
	if _, has := claims["nbf"]; has {
		nbf, ok := claimNumericDate(claims, "nbf")
		if !ok || nbf.After(now.Add(time.Minute)) {
			return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion is not valid yet")
		}
	}
	if iat.After(now.Add(time.Minute)) {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion iat is in the future")
	}
	if life := exp.Sub(iat); life > s.idJAGMaxAssertionTTL {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion lifetime %s exceeds the accepted maximum %s", life, s.idJAGMaxAssertionTTL)
	}
	// rfc7523bis: the issuer is the only audience, as a string, so an
	// assertion made for another server's token endpoint is useless here
	// and one made for omega is useless anywhere else.
	if aud, _ := claims["aud"].(string); aud != issuer {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion aud must be the string %q", issuer)
	}
	jti, _ := claims["jti"].(string)
	if jti == "" || len(jti) > dpopMaxJTI {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion must carry a jti of at most %d bytes", dpopMaxJTI)
	}
	// Check the binding before spending the jti, so a refused request
	// does not burn the client's assertion.
	if !client.SPIFFEID.MemberOf(s.ca.TrustDomain()) {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client %q is bound to %q, which is not in trust domain %q", client.ClientID, client.SPIFFEID, s.ca.TrustDomain())
	}
	// A private_key_jwt assertion is a bearer credential once issued,
	// so it is single use: a leaked one cannot be replayed.
	fresh, err := s.clientAssertionReplay.firstUseBy(client.ClientID, jti, now)
	if errors.Is(err, errReplayOwnerQuota) {
		return client, newOAuthErr(http.StatusTooManyRequests, "invalid_request", "%s", err)
	}
	if err != nil {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusServiceUnavailable, "temporarily_unavailable", "%s", err)
	}
	if !fresh {
		return IDJAGRegisteredClient{}, newOAuthErr(http.StatusUnauthorized, "invalid_client", "client_assertion has already been used")
	}
	return client, nil
}
