// Package oidc is the external OIDC IdP federation layer: it accepts
// ID tokens from operator-configured upstream IdPs (Keycloak, Okta,
// Entra ID, Google Workspace, Dex, Authentik, ...), validates them
// against the IdP's JWKS, and projects the claims onto a SPIFFE ID
// the rest of omega can use as a Human principal.
//
// The package is intentionally narrow: discovery + JWKS fetch +
// signature/iss/aud/exp validation. SPIFFE ID rendering and
// JWT-SVID issuance live in the caller (api package) so the same
// validator can be reused by future surfaces (e.g. an admin UI
// session bridge) without dragging in CA dependencies.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// IDPConfig declares one upstream IdP that omega will accept tokens
// from. Name is the operator-facing handle used in
// `POST /v1/oidc/exchange` requests; Issuer is the OIDC discovery
// origin (its `/.well-known/openid-configuration` is fetched on
// first use and again after a day); Audiences are the values an
// incoming token's `aud` claim must match.
type IDPConfig struct {
	Name      string
	Issuer    string
	Audiences []string
	// SPIFFEIDTemplate is rendered with the validated claims to
	// produce the Human SPIFFE ID. Placeholders supported by the
	// caller are documented next to its render function; the
	// registry never interprets the template itself.
	SPIFFEIDTemplate string
	// RequiredTyp, when set, is the JOSE `typ` the token must carry
	// (RFC 8725 §3.11), so an ID token cannot pass as an ID-JAG.
	RequiredTyp string
	// ExactAudience requires `aud` to hold exactly one value.
	ExactAudience bool
	// DefaultResources is used by the ID-JAG grant only: the resources
	// an ID-JAG from this IdP grants when it has no `resource` claim
	// (draft-ietf-oauth-identity-assertion-authz-grant-06 §5.2). Empty
	// means such an ID-JAG is refused.
	DefaultResources []string
}

// Validate returns nil iff the config is internally consistent.
func (c IDPConfig) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("oidc: idp name is empty")
	}
	if strings.TrimSpace(c.Issuer) == "" {
		return errors.New("oidc: idp issuer is empty")
	}
	if !strings.HasPrefix(c.Issuer, "https://") && !strings.HasPrefix(c.Issuer, "http://") {
		return fmt.Errorf("oidc: idp %q: issuer must be an http(s) URL", c.Name)
	}
	if strings.TrimSpace(c.SPIFFEIDTemplate) == "" {
		return fmt.Errorf("oidc: idp %q: spiffe_id_template is empty", c.Name)
	}
	// Audiences must be non-empty: go-jose skips the `aud` check
	// entirely when AnyAudience is empty, which would accept any token
	// minted for any relying party at this issuer (confused deputy).
	// Require at least one expected audience so the check is enforced.
	if len(c.Audiences) == 0 {
		return fmt.Errorf("oidc: idp %q: at least one audience is required", c.Name)
	}
	for _, a := range c.Audiences {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("oidc: idp %q: audience values must be non-empty", c.Name)
		}
	}
	return nil
}

// Claims is the validated payload of an external ID token. Standard
// OIDC claims are surfaced as their own fields; the full claim set
// is also returned for templates that reference e.g. `groups` or
// `email_verified`.
type Claims struct {
	Issuer      string
	Subject     string
	Audience    []string
	Email       string
	PreferredUN string
	Name        string
	Raw         map[string]any
	IssuedAt    time.Time
	ExpiresAt   time.Time
	IDPName     string // copied from IDPConfig.Name for downstream rendering
}

// Registry is the omega-server's view of all configured IdPs.
// Lookups are by Name; the underlying IdP client owns its own
// discovery and JWKS cache.
type Registry struct {
	idps map[string]*idpClient
}

// NewRegistry initialises one idpClient per config. Discovery is
// lazy (first Validate call against an IdP triggers it) so server
// startup does not depend on every configured IdP being reachable
// at boot.
func NewRegistry(configs []IDPConfig) (*Registry, error) {
	idps := make(map[string]*idpClient, len(configs))
	for _, c := range configs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if _, dup := idps[c.Name]; dup {
			return nil, fmt.Errorf("oidc: duplicate idp name %q", c.Name)
		}
		idps[c.Name] = newIDPClient(c)
	}
	return &Registry{idps: idps}, nil
}

// Names returns the registered IdP names in stable (lexicographic)
// order. Map iteration in Go is non-deterministic, so callers that
// log or render the names get a consistent listing across runs.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.idps))
	for n := range r.idps {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ErrUnknownIDP is returned when the caller asks for an IdP that
// was not configured at startup.
var ErrUnknownIDP = errors.New("oidc: unknown idp")

// Lookup returns the IDPConfig for name or ErrUnknownIDP.
func (r *Registry) Lookup(name string) (IDPConfig, error) {
	c, ok := r.idps[name]
	if !ok {
		return IDPConfig{}, fmt.Errorf("%w: %q", ErrUnknownIDP, name)
	}
	return c.cfg, nil
}

// Validate parses idToken, verifies its signature against the named
// IdP's JWKS, checks `iss` matches the configured issuer, `aud`
// intersects the configured audiences, and `exp` is in the future.
// Returns the projected Claims on success.
func (r *Registry) Validate(ctx context.Context, idpName, idToken string) (*Claims, error) {
	c, ok := r.idps[idpName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownIDP, idpName)
	}
	return c.validate(ctx, idToken)
}

// ValidateByIssuer routes on the unverified `iss` to pick the IdP, then
// fully validates against it; a forged `iss` only selects keys that fail
// verification. An issuer configured twice is rejected as ambiguous.
func (r *Registry) ValidateByIssuer(ctx context.Context, token string) (*Claims, error) {
	parsed, err := jwt.ParseSigned(token, supportedSigAlgs)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse token: %w", err)
	}
	var peek struct {
		Issuer string `json:"iss"`
	}
	if err := parsed.UnsafeClaimsWithoutVerification(&peek); err != nil {
		return nil, fmt.Errorf("oidc: read token issuer: %w", err)
	}
	if peek.Issuer == "" {
		return nil, errors.New("oidc: token has no iss claim")
	}
	var match *idpClient
	for _, c := range r.idps {
		if c.cfg.Issuer != peek.Issuer {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("oidc: issuer %q is configured on more than one idp", peek.Issuer)
		}
		match = c
	}
	if match == nil {
		return nil, fmt.Errorf("%w: no idp is configured for issuer %q", ErrUnknownIDP, peek.Issuer)
	}
	return match.validate(ctx, token)
}

// idpClient handles discovery, JWKS fetching, and validation for one
// upstream IdP. Discovery + JWKS are cached behind a mutex; the JWKS
// is re-fetched when validation fails with an unknown `kid`, with a
// short cooldown to prevent thrash against a misconfigured IdP, and
// after jwksMaxAge, so a key the IdP withdrew stops verifying tokens.
//
// The discovery document is cached for discoveryMaxAge and fetched
// again on an unknown `kid`, so an IdP that moves its `jwks_uri` is
// followed without a restart. A failed re-fetch keeps the last good
// document; a failure is not retried within the cooldown.
type idpClient struct {
	cfg  IDPConfig
	http *http.Client
	now  func() time.Time

	// discMu serializes discovery fetches so concurrent callers wait
	// for one fetch rather than each sending their own.
	discMu sync.Mutex

	mu             sync.Mutex
	jwksURI        string
	discoveredAt   time.Time
	discoveryErr   error
	discoveryErrAt time.Time
	jwks           *jose.JSONWebKeySet
	jwksFetchedAt  time.Time
	lastRefresh    time.Time
}

func newIDPClient(cfg IDPConfig) *idpClient {
	return &idpClient{
		cfg:  cfg,
		http: &http.Client{Timeout: 10 * time.Second},
		now:  time.Now,
	}
}

// discoveryDocument is the minimal subset of OIDC Discovery 1.0
// fields we consume. Other fields are ignored even when present.
type discoveryDocument struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

const (
	// discoveryMaxAge bounds how long a discovery document is used
	// before it is fetched again. OIDC Discovery 1.0 sets no lifetime.
	discoveryMaxAge = 24 * time.Hour
	// discoveryStaleLimit bounds how long the last good document
	// stands in while discovery fails. Past it, validation fails
	// closed until the IdP answers again, so a jwks_uri the IdP moved
	// away from (a revoked key, say) is not trusted indefinitely.
	discoveryStaleLimit = 7 * 24 * time.Hour
	// jwksMaxAge and jwksStaleLimit are the same two bounds for the key
	// set: the age past which it is fetched again, and the age past
	// which it no longer verifies tokens while fetching fails.
	jwksMaxAge     = discoveryMaxAge
	jwksStaleLimit = discoveryStaleLimit
	// maxMetadataBytes caps a discovery document or JWKS body.
	maxMetadataBytes = 1 << 20
)

// ensureDiscovery makes sure a jwks_uri is known. With force it
// fetches the document again unless it was fetched within the
// cooldown, which is how a `kid` miss follows a moved jwks_uri.
func (c *idpClient) ensureDiscovery(ctx context.Context, force bool) error {
	have, done, err := c.cachedDiscovery(force)
	if done {
		return err
	}
	if have {
		// A usable document is cached: do not wait behind a fetch
		// another caller already has in flight.
		if !c.discMu.TryLock() {
			return nil
		}
	} else {
		c.discMu.Lock()
	}
	defer c.discMu.Unlock()
	// Another caller may have finished a fetch while this one waited.
	if have, done, err = c.cachedDiscovery(force); done {
		return err
	}
	uri, err := c.fetchDiscovery(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		// A caller that gave up says nothing about the IdP, so only
		// the IdP's own failures hold off the next fetch.
		if ctx.Err() == nil {
			c.discoveryErr, c.discoveryErrAt = err, c.now()
		}
		if have {
			// Keep validating against the last good document.
			slog.Warn("oidc: discovery refetch failed; using the last good document",
				"idp", c.cfg.Name, "discovered_at", c.discoveredAt, "err", err)
			return nil
		}
		return err
	}
	c.discoveryErr = nil
	c.discoveredAt = c.now()
	if uri != c.jwksURI {
		// Keys from the old location say nothing about the new one.
		c.jwksURI = uri
		c.jwks = nil
		c.lastRefresh = time.Time{}
	}
	return nil
}

// cachedDiscovery reports whether a jwks_uri is cached and whether
// ensureDiscovery is done without a fetch, with the error to return.
func (c *idpClient) cachedDiscovery(force bool) (have, done bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	age := now.Sub(c.discoveredAt)
	have = c.jwksURI != "" && age < discoveryStaleLimit
	switch {
	case have && age < discoveryMaxAge && (!force || age < jwksRefreshCooldown):
		return have, true, nil
	case c.discoveryErr != nil && now.Sub(c.discoveryErrAt) < jwksRefreshCooldown:
		if have {
			return have, true, nil
		}
		return have, true, c.discoveryErr
	}
	return have, false, nil
}

func (c *idpClient) fetchDiscovery(ctx context.Context) (string, error) {
	endpoint := strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("oidc: idp %q: build discovery request: %w", c.cfg.Name, err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("oidc: idp %q: fetch discovery: %w", c.cfg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		preview, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", fmt.Errorf("oidc: idp %q: discovery returned %d: %s", c.cfg.Name, resp.StatusCode, strings.TrimSpace(string(preview)))
	}
	var doc discoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(&doc); err != nil {
		return "", fmt.Errorf("oidc: idp %q: decode discovery: %w", c.cfg.Name, err)
	}
	// OIDC Discovery 1.0 §4.3: the issuer must be identical.
	if doc.Issuer != c.cfg.Issuer {
		return "", fmt.Errorf("oidc: idp %q: discovery issuer %q does not match configured %q", c.cfg.Name, doc.Issuer, c.cfg.Issuer)
	}
	if doc.JWKSURI == "" {
		return "", fmt.Errorf("oidc: idp %q: discovery has no jwks_uri", c.cfg.Name)
	}
	// An https issuer must not hand out its keys over plain HTTP.
	if isHTTPS(c.cfg.Issuer) && !isHTTPS(doc.JWKSURI) {
		return "", fmt.Errorf("oidc: idp %q: discovery jwks_uri %q is not https", c.cfg.Name, doc.JWKSURI)
	}
	return doc.JWKSURI, nil
}

// isHTTPS compares the scheme case-insensitively (RFC 3986 §3.1).
func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https"
}

const jwksRefreshCooldown = 30 * time.Second

var (
	errJWKSURIMoved = errors.New("oidc: jwks uri changed during refresh")
	errJWKSCooldown = errors.New("oidc: jwks refresh cooldown in effect")
)

// refreshJWKS fetches the key set, once more if discovery moved it
// while the first fetch was in flight.
func (c *idpClient) refreshJWKS(ctx context.Context) error {
	err := c.fetchJWKS(ctx)
	if errors.Is(err, errJWKSURIMoved) {
		err = c.fetchJWKS(ctx)
	}
	return err
}

func (c *idpClient) fetchJWKS(ctx context.Context) error {
	c.mu.Lock()
	if !c.lastRefresh.IsZero() && c.now().Sub(c.lastRefresh) < jwksRefreshCooldown {
		c.mu.Unlock()
		return errJWKSCooldown
	}
	uri := c.jwksURI
	c.mu.Unlock()
	if uri == "" {
		return errors.New("oidc: jwks uri not yet discovered")
	}
	jwks, err := c.getJWKS(ctx, uri)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwksURI != uri {
		return errJWKSURIMoved
	}
	if err != nil {
		// A failure from the IdP starts the cooldown too, so a broken
		// key endpoint is not asked again on every request.
		if ctx.Err() == nil {
			c.lastRefresh = c.now()
		}
		return err
	}
	c.jwks = jwks
	c.jwksFetchedAt = c.now()
	c.lastRefresh = c.jwksFetchedAt
	return nil
}

// ensureJWKS makes sure a key set no older than jwksMaxAge is cached, or
// one within jwksStaleLimit while the IdP does not serve its keys.
func (c *idpClient) ensureJWKS(ctx context.Context) error {
	if have, age := c.jwksAge(); have && age < jwksMaxAge {
		return nil
	}
	err := c.refreshJWKS(ctx)
	if err == nil {
		return nil
	}
	// Read the age again: a cooldown may mean another caller has just
	// fetched the set.
	have, age := c.jwksAge()
	if !have || age >= jwksStaleLimit {
		return err
	}
	if !errors.Is(err, errJWKSCooldown) {
		slog.Warn("oidc: jwks refetch failed; using the last good key set", "idp", c.cfg.Name, "age", age, "err", err)
	}
	return nil
}

// jwksAge reports whether a key set is cached and how old it is.
func (c *idpClient) jwksAge() (bool, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.jwks != nil, c.now().Sub(c.jwksFetchedAt)
}

func (c *idpClient) getJWKS(ctx context.Context, uri string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: idp %q: build jwks request: %w", c.cfg.Name, err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: idp %q: fetch jwks: %w", c.cfg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		preview, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, fmt.Errorf("oidc: idp %q: jwks returned %d: %s", c.cfg.Name, resp.StatusCode, strings.TrimSpace(string(preview)))
	}
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("oidc: idp %q: decode jwks: %w", c.cfg.Name, err)
	}
	return &jwks, nil
}

func (c *idpClient) jwksSnapshot() *jose.JSONWebKeySet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.jwks
}

// supportedSigAlgs is the closed set of JWS algorithms we accept on
// ID tokens. RS256 and ES256 cover essentially every production
// OIDC provider; PS256 is the OIDC Federation recommendation.
// Symmetric (HS*) algorithms are deliberately excluded because they
// would require sharing a secret with the IdP, which is incompatible
// with public OIDC discovery.
var supportedSigAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.PS256, jose.PS384, jose.PS512}

func (c *idpClient) validate(ctx context.Context, idToken string) (*Claims, error) {
	if strings.TrimSpace(idToken) == "" {
		return nil, errors.New("oidc: id_token is empty")
	}
	if err := c.ensureDiscovery(ctx, false); err != nil {
		return nil, err
	}
	if err := c.ensureJWKS(ctx); err != nil {
		return nil, err
	}
	parsed, err := jwt.ParseSigned(idToken, supportedSigAlgs)
	if err != nil {
		return nil, fmt.Errorf("oidc: idp %q: parse id_token: %w", c.cfg.Name, err)
	}
	if c.cfg.RequiredTyp != "" {
		if err := checkTyp(parsed.Headers, c.cfg.RequiredTyp); err != nil {
			return nil, fmt.Errorf("oidc: idp %q: %w", c.cfg.Name, err)
		}
	}
	jwks := c.jwksSnapshot()
	// Look up the kid; refresh once on miss to handle key rotation.
	var keyFound bool
	if jwks != nil {
		for _, h := range parsed.Headers {
			if jwks.Key(h.KeyID) != nil {
				keyFound = true
				break
			}
		}
	}
	if !keyFound {
		// The IdP may have rotated its keys or moved them to a new
		// jwks_uri: look at discovery again, then at the keys.
		if err := c.ensureDiscovery(ctx, true); err != nil {
			return nil, err
		}
		if err := c.refreshJWKS(ctx); err != nil && !errors.Is(err, errJWKSCooldown) {
			return nil, err
		}
		jwks = c.jwksSnapshot()
	}
	if jwks == nil {
		// Discovery moved the keys and fetching the new set failed.
		return nil, fmt.Errorf("oidc: idp %q: no key set available", c.cfg.Name)
	}
	// One Claims call, two destinations: go-jose verifies the
	// signature once and unmarshals into every dest. Calling twice
	// would re-verify the signature against the JWKS for no benefit.
	var (
		raw map[string]any
		std jwt.Claims
	)
	if err := parsed.Claims(jwks, &raw, &std); err != nil {
		return nil, fmt.Errorf("oidc: idp %q: verify id_token: %w", c.cfg.Name, err)
	}
	if std.Issuer != c.cfg.Issuer {
		return nil, fmt.Errorf("oidc: idp %q: iss mismatch (token=%q config=%q)", c.cfg.Name, std.Issuer, c.cfg.Issuer)
	}
	// OIDC Core §2 makes sub, exp and iat REQUIRED (so does the ID-JAG
	// draft); go-jose checks exp only when it is present.
	switch {
	case std.Subject == "":
		return nil, fmt.Errorf("oidc: idp %q: token has no sub", c.cfg.Name)
	case std.Expiry == nil:
		return nil, fmt.Errorf("oidc: idp %q: token has no exp", c.cfg.Name)
	case std.IssuedAt == nil:
		return nil, fmt.Errorf("oidc: idp %q: token has no iat", c.cfg.Name)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{
		AnyAudience: jwt.Audience(c.cfg.Audiences),
		Time:        c.now(),
	}, 30*time.Second); err != nil {
		return nil, fmt.Errorf("oidc: idp %q: claim validation: %w", c.cfg.Name, err)
	}
	if c.cfg.ExactAudience && len(std.Audience) != 1 {
		return nil, fmt.Errorf("oidc: idp %q: aud must contain exactly one value, got %d", c.cfg.Name, len(std.Audience))
	}
	cl := &Claims{
		Issuer:   std.Issuer,
		Subject:  std.Subject,
		Audience: []string(std.Audience),
		Raw:      raw,
		IDPName:  c.cfg.Name,
	}
	if std.IssuedAt != nil {
		cl.IssuedAt = std.IssuedAt.Time()
	}
	if std.Expiry != nil {
		cl.ExpiresAt = std.Expiry.Time()
	}
	if s, _ := raw["email"].(string); s != "" {
		cl.Email = s
	}
	if s, _ := raw["preferred_username"].(string); s != "" {
		cl.PreferredUN = s
	}
	if s, _ := raw["name"].(string); s != "" {
		cl.Name = s
	}
	return cl, nil
}

// checkTyp requires every JOSE header to carry the wanted typ.
func checkTyp(headers []jose.Header, want string) error {
	if len(headers) == 0 {
		return errors.New("token has no JOSE header")
	}
	for _, h := range headers {
		got, _ := h.ExtraHeaders[jose.HeaderType].(string)
		if !TypMatches(got, want) {
			return fmt.Errorf("typ header %q does not match required %q", got, want)
		}
	}
	return nil
}

// TypMatches compares per RFC 7515 §4.1.9: case-insensitive, optional
// "application/" prefix.
func TypMatches(got, want string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		return strings.TrimPrefix(s, "application/")
	}
	return got != "" && norm(got) == norm(want)
}
