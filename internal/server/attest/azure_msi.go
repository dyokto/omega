package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/sync/singleflight"
)

// ErrMSITokenRejected is wrapped into every error that represents a
// failed check on a managed-identity access token itself. Failures to
// reach Microsoft Entra ID (discovery or JWKS) are not wrapped, so the
// HTTP layer answers them with 502 and does not audit them as a deny.
var ErrMSITokenRejected = errors.New("azure msi attest: token rejected")

// ErrMSITokenUntrusted wraps ErrMSITokenRejected for a token refused
// before it was shown to come from an allowed tenant: unparseable,
// oversized, from a tenant or issuer not configured, with no known key,
// or with a bad signature. Anyone can send one, so the HTTP layer counts
// these in a metric instead of writing an audit row.
var ErrMSITokenUntrusted = fmt.Errorf("%w: not from an allowed tenant", ErrMSITokenRejected)

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// DefaultAzureAuthority is the Microsoft Entra ID authority host for the
// global Azure cloud.
const DefaultAzureAuthority = "https://login.microsoftonline.com"

// maxAzureTokenLen bounds the token omega will parse. Managed-identity
// access tokens are a few KiB.
const maxAzureTokenLen = 16 << 10

const (
	azureLeeway          = time.Minute
	azureRefreshCooldown = 30 * time.Second
	// azureJWKSRefreshAfter is how often a cached key set is replaced.
	azureJWKSRefreshAfter = 24 * time.Hour
	// azureDiscoveryRefreshAfter is how often the discovery documents
	// are read again, so that a moved jwks_uri is followed.
	azureDiscoveryRefreshAfter = 24 * time.Hour
	// azureJWKSMaxAge bounds how long a key set keeps serving when
	// Entra cannot be reached to replace it. Past it, enrollment fails
	// with an infrastructure error.
	azureJWKSMaxAge = 48 * time.Hour
	// azureFailureBackoff is how long a failed discovery or JWKS fetch
	// is remembered before Entra is asked again.
	azureFailureBackoff = 5 * time.Second
	// azureFetchTimeout bounds one discovery or JWKS fetch.
	azureFetchTimeout = 10 * time.Second
)

// AzureMSIConfig configures an AzureMSIAttestor.
type AzureMSIConfig struct {
	// Tenants are the Microsoft Entra tenant IDs whose managed
	// identities may enroll. Required.
	Tenants []string
	// Audiences are the values the token's `aud` must match: the
	// application ID URI or client ID of the app registration that
	// stands for omega. Required.
	Audiences []string
	// Authority is the Entra authority host; empty means
	// DefaultAzureAuthority. Sovereign clouds use their own host.
	Authority string
	// HTTPClient fetches discovery documents and keys; nil means a
	// client with a 10s timeout.
	HTTPClient *http.Client
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// AzureMSIClaims are the claims of a verified managed-identity token
// that omega uses. The resource fields are parsed from `xms_mirid` and
// are empty when it is not a top-level resource ID.
type AzureMSIClaims struct {
	TenantID         string
	ObjectID         string
	Issuer           string
	Audience         []string
	ResourceID       string
	SubscriptionID   string
	ResourceGroup    string
	ResourceProvider string
	ResourceType     string
	ResourceName     string
}

// AzureMSIAttestor validates Microsoft Entra ID access tokens issued to
// Azure managed identities against each configured tenant's OpenID
// Connect metadata.
type AzureMSIAttestor struct {
	tenants   map[string]*azureTenant
	audiences []string
	http      *http.Client
	now       func() time.Time
}

type azureTenant struct {
	id string
	// metadataURLs are the tenant's v1.0 and v2.0 discovery documents.
	// A managed identity gets a v1.0 token unless the resource app
	// asks for v2.0, and the two carry different `iss` values.
	metadataURLs []string

	flight    singleflight.Group
	mu        sync.Mutex
	issuers   []*azureIssuer
	fetchedAt time.Time
	failedAt  time.Time
	lastErr   error
}

type azureIssuer struct {
	issuer  string
	jwksURI string

	flight      singleflight.Group
	mu          sync.Mutex
	jwks        *jose.JSONWebKeySet
	lastRefresh time.Time
	failedAt    time.Time
	lastErr     error
}

// NewAzureMSIAttestor validates cfg and returns an attestor. Nothing is
// fetched until the first token arrives, so startup does not depend on
// reaching Entra ID.
func NewAzureMSIAttestor(cfg AzureMSIConfig) (*AzureMSIAttestor, error) {
	if len(cfg.Tenants) == 0 {
		return nil, errors.New("azure msi attest: at least one tenant is required")
	}
	if len(cfg.Audiences) == 0 {
		return nil, errors.New("azure msi attest: at least one audience is required")
	}
	for _, a := range cfg.Audiences {
		if strings.TrimSpace(a) == "" {
			return nil, errors.New("azure msi attest: audience values must be non-empty")
		}
	}
	authority := strings.TrimRight(cfg.Authority, "/")
	if authority == "" {
		authority = DefaultAzureAuthority
	}
	au, err := url.Parse(authority)
	if err != nil || au.Host == "" {
		return nil, fmt.Errorf("azure msi attest: authority %q is not a URL", cfg.Authority)
	}
	if err := httpsOrLoopback(au); err != nil {
		return nil, fmt.Errorf("azure msi attest: authority: %w", err)
	}
	tenants := make(map[string]*azureTenant, len(cfg.Tenants))
	for _, tid := range cfg.Tenants {
		// tid is always a GUID, so a domain name here could never match.
		if !guidRE.MatchString(tid) {
			return nil, fmt.Errorf("azure msi attest: tenant %q is not a tenant ID (a GUID)", tid)
		}
		// Entra writes GUIDs in lower case; so does omega, so that the
		// lookup, the tid check and {tenant_id} do not depend on how
		// the flag was typed.
		tid = strings.ToLower(tid)
		tenants[tid] = &azureTenant{id: tid, metadataURLs: []string{
			authority + "/" + tid + "/.well-known/openid-configuration",
			authority + "/" + tid + "/v2.0/.well-known/openid-configuration",
		}}
	}
	hc := &http.Client{Timeout: azureFetchTimeout}
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		hc = &c
	}
	hc.CheckRedirect = refuseDowngrade
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &AzureMSIAttestor{tenants: tenants, audiences: slices.Clone(cfg.Audiences), http: hc, now: now}, nil
}

// Tenants returns the configured tenant IDs in sorted order.
func (a *AzureMSIAttestor) Tenants() []string {
	out := make([]string, 0, len(a.tenants))
	for t := range a.tenants {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

type azureClaims struct {
	TenantID string `json:"tid"`
	ObjectID string `json:"oid"`
	Scope    string `json:"scp"`
	IDType   string `json:"idtyp"`
	MIRID    string `json:"xms_mirid"`
}

// Attest verifies token and returns its claims. The token must be an
// RS256 JWT from a configured tenant, signed by a key in the JWKS named
// by the tenant's discovery document whose `issuer` equals the token's
// `iss`, unexpired, for one of the audiences, with `tid` equal to that
// tenant and an `oid`. Tokens issued on behalf of a user (`scp` present,
// or `idtyp` other than `app`) are refused.
//
// A rejected token whose signature verified comes back with its claims
// as well as the error, so the caller can name the identity in the
// audit row; any other error comes with nil claims.
func (a *AzureMSIAttestor) Attest(ctx context.Context, token string) (*AzureMSIClaims, error) {
	if a == nil {
		return nil, errors.New("azure msi attest: attestor is nil (not configured)")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%w: token is empty", ErrMSITokenUntrusted)
	}
	if len(token) > maxAzureTokenLen {
		return nil, fmt.Errorf("%w: token is %d bytes, more than %d", ErrMSITokenUntrusted, len(token), maxAzureTokenLen)
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, fmt.Errorf("%w: parse: %v", ErrMSITokenUntrusted, err)
	}
	var peek struct {
		Issuer   string `json:"iss"`
		TenantID string `json:"tid"`
	}
	if err := parsed.UnsafeClaimsWithoutVerification(&peek); err != nil {
		return nil, fmt.Errorf("%w: read claims: %v", ErrMSITokenUntrusted, err)
	}
	tenant, ok := a.tenants[strings.ToLower(peek.TenantID)]
	if !ok {
		return nil, fmt.Errorf("%w: tenant %q is not allowed", ErrMSITokenUntrusted, clip(peek.TenantID))
	}
	issuers, err := tenant.discover(ctx, a.http)
	if err != nil {
		return nil, err
	}
	var iss *azureIssuer
	for _, i := range issuers {
		if i.issuer == peek.Issuer {
			iss = i
			break
		}
	}
	if iss == nil {
		return nil, fmt.Errorf("%w: issuer %q is not tenant %s's", ErrMSITokenUntrusted, clip(peek.Issuer), tenant.id)
	}
	if len(parsed.Headers) != 1 || parsed.Headers[0].KeyID == "" {
		return nil, fmt.Errorf("%w: token has no kid", ErrMSITokenUntrusted)
	}
	key, err := iss.key(ctx, a.http, parsed.Headers[0].KeyID)
	if err != nil {
		return nil, err
	}
	var std jwt.Claims
	var c azureClaims
	if err := parsed.Claims(key, &std, &c); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMSITokenUntrusted, err)
	}
	// From here the token is signed by an allowed tenant, and the claims
	// go back with the error for the audit row.
	out := &AzureMSIClaims{
		TenantID:   tenant.id,
		ObjectID:   c.ObjectID,
		Issuer:     std.Issuer,
		Audience:   std.Audience,
		ResourceID: c.MIRID,
	}
	if std.Expiry == nil {
		return out, fmt.Errorf("%w: token has no exp", ErrMSITokenRejected)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{
		Issuer:      iss.issuer,
		AnyAudience: jwt.Audience(a.audiences),
		Time:        a.now(),
	}, azureLeeway); err != nil {
		return out, fmt.Errorf("%w: %v", ErrMSITokenRejected, err)
	}
	if !strings.EqualFold(c.TenantID, tenant.id) {
		return out, fmt.Errorf("%w: tid %q does not match the issuer's tenant", ErrMSITokenRejected, clip(c.TenantID))
	}
	if c.ObjectID == "" {
		return out, fmt.Errorf("%w: token has no oid", ErrMSITokenRejected)
	}
	if c.Scope != "" || (c.IDType != "" && c.IDType != "app") {
		return out, fmt.Errorf("%w: token was issued for a user, not a managed identity", ErrMSITokenRejected)
	}
	// Nothing else tells a managed identity's token from a
	// client-credentials token of any service principal in the tenant
	// that can get omega's audience. Entra puts xms_mirid, the identity's
	// Azure resource ID, only in managed-identity tokens.
	if !isAzureResourceID(c.MIRID) {
		return out, fmt.Errorf("%w: token has no xms_mirid resource ID, so it is not a managed identity's", ErrMSITokenRejected)
	}
	if r, ok := parseAzureResourceID(c.MIRID); ok {
		out.SubscriptionID, out.ResourceGroup = r.subscription, r.group
		out.ResourceProvider, out.ResourceType, out.ResourceName = r.provider, r.typ, r.name
	}
	return out, nil
}

// isAzureResourceID reports whether id looks like an Azure resource ID,
// /subscriptions/{sub}/resourceGroups/{rg}/providers/..., child
// resources included.
func isAzureResourceID(id string) bool {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(parts) < 8 || !strings.HasPrefix(id, "/") ||
		!strings.EqualFold(parts[0], "subscriptions") ||
		!strings.EqualFold(parts[2], "resourceGroups") ||
		!strings.EqualFold(parts[4], "providers") {
		return false
	}
	return !slices.Contains(parts, "")
}

type azureResourceID struct {
	subscription, group, provider, typ, name string
}

// parseAzureResourceID splits a top-level Azure resource ID,
// /subscriptions/{sub}/resourceGroups/{rg}/providers/{ns}/{type}/{name}.
// Azure treats every part case-insensitively and does not keep one
// case for them (ARM may report a resource group in another case than
// it was created with), so ASCII letters are lowercased: one identity
// always renders the same SPIFFE ID. Child resources (more segments)
// and anything else are refused: their last segment alone does not name
// a resource.
func parseAzureResourceID(id string) (azureResourceID, bool) {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(parts) != 8 ||
		!strings.EqualFold(parts[0], "subscriptions") ||
		!strings.EqualFold(parts[2], "resourceGroups") ||
		!strings.EqualFold(parts[4], "providers") {
		return azureResourceID{}, false
	}
	for _, p := range parts {
		if p == "" {
			return azureResourceID{}, false
		}
	}
	for i := range parts {
		parts[i] = lowerASCII(parts[i])
	}
	return azureResourceID{subscription: parts[1], group: parts[3], provider: parts[5], typ: parts[6], name: parts[7]}, true
}

// lowerASCII lowercases A-Z only. strings.ToLower also maps U+212A to
// "k" and U+0130 to "i", both allowed in a resource group name, which
// would give two resource groups the same SPIFFE ID. Left as they are,
// they are refused when the ID is parsed.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// discover returns the tenant's issuers, fetching the v1.0 and v2.0
// metadata on first use and again once a day. Concurrent callers share
// one fetch, and a failure is remembered for azureFailureBackoff before
// Entra is asked again. When a later fetch fails the last issuers stay in
// use; azureJWKSMaxAge still bounds how long their keys do. Failures are
// returned unwrapped.
func (t *azureTenant) discover(ctx context.Context, hc *http.Client) ([]*azureIssuer, error) {
	t.mu.Lock()
	last := t.issuers
	if last != nil && time.Since(t.fetchedAt) < azureDiscoveryRefreshAfter {
		defer t.mu.Unlock()
		return last, nil
	}
	if !t.failedAt.IsZero() && time.Since(t.failedAt) < azureFailureBackoff {
		defer t.mu.Unlock()
		if last != nil {
			return last, nil
		}
		return nil, t.lastErr
	}
	t.mu.Unlock()
	v, err := await(ctx, t.flight.DoChan("discover", func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), azureFetchTimeout)
		defer cancel()
		issuers, err := t.fetch(fctx, hc)
		t.mu.Lock()
		defer t.mu.Unlock()
		if err != nil {
			t.failedAt, t.lastErr = time.Now(), err
			if t.issuers != nil {
				slog.Warn("azure msi attest: refreshing the discovery documents failed; using the last ones", "tenant", t.id, "err", err)
			}
			return nil, err
		}
		// An unchanged issuer keeps its cached keys.
		for n, i := range issuers {
			for _, old := range t.issuers {
				if old.issuer == i.issuer && old.jwksURI == i.jwksURI {
					issuers[n] = old
				}
			}
		}
		t.issuers, t.fetchedAt = issuers, time.Now()
		t.failedAt, t.lastErr = time.Time{}, nil
		return issuers, nil
	}))
	if err != nil {
		if last != nil && ctx.Err() == nil {
			return last, nil
		}
		return nil, err
	}
	return v.([]*azureIssuer), nil
}

// issuerOfTenant reports whether issuer is an absolute URL whose first
// path segment is the tenant ID, as both of Entra's issuers are:
// https://sts.windows.net/{tid}/ and {authority}/{tid}/v2.0.
func issuerOfTenant(issuer, tenant string) bool {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return false
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	return strings.EqualFold(first, tenant)
}

func (t *azureTenant) fetch(ctx context.Context, hc *http.Client) ([]*azureIssuer, error) {
	var out []*azureIssuer
	for _, u := range t.metadataURLs {
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := getJSON(ctx, hc, u, &doc); err != nil {
			return nil, fmt.Errorf("azure msi attest: tenant %s: discovery: %w", t.id, err)
		}
		if !issuerOfTenant(doc.Issuer, t.id) {
			return nil, fmt.Errorf("azure msi attest: tenant %s: discovery at %s names issuer %q", t.id, u, clip(doc.Issuer))
		}
		ju, err := url.Parse(doc.JWKSURI)
		if err != nil || ju.Host == "" {
			return nil, fmt.Errorf("azure msi attest: tenant %s: discovery has no usable jwks_uri", t.id)
		}
		if err := httpsOrLoopback(ju); err != nil {
			return nil, fmt.Errorf("azure msi attest: tenant %s: jwks_uri: %w", t.id, err)
		}
		out = append(out, &azureIssuer{issuer: doc.Issuer, jwksURI: doc.JWKSURI})
	}
	return out, nil
}

// key returns the signing key kid from the issuer's JWKS. The set is
// fetched on first use, replaced once a day, and fetched again, at most
// every 30s, when kid is not in it (Entra rotates its keys). If a
// replacement fails, the cached set keeps serving keys it holds until
// it is azureJWKSMaxAge old. A kid still missing after a successful
// fetch is a rejection; a fetch failure is not.
func (i *azureIssuer) key(ctx context.Context, hc *http.Client, kid string) (*jose.JSONWebKey, error) {
	i.mu.Lock()
	set, age := i.jwks, time.Since(i.lastRefresh)
	i.mu.Unlock()
	k := lookupKey(set, kid)
	if set == nil || age >= azureJWKSRefreshAfter || (k == nil && age >= azureRefreshCooldown) {
		fresh, err := i.refresh(ctx, hc)
		switch {
		case err == nil:
			k = lookupKey(fresh, kid)
		case k == nil || age >= azureJWKSMaxAge:
			return nil, fmt.Errorf("azure msi attest: jwks: %w", err)
		}
	}
	if k == nil {
		return nil, fmt.Errorf("%w: no key %q in %s", ErrMSITokenUntrusted, clip(kid), i.jwksURI)
	}
	return k, nil
}

// refresh fetches the JWKS. Concurrent callers share one fetch, and a
// failure is remembered for azureFailureBackoff.
func (i *azureIssuer) refresh(ctx context.Context, hc *http.Client) (*jose.JSONWebKeySet, error) {
	i.mu.Lock()
	if !i.failedAt.IsZero() && time.Since(i.failedAt) < azureFailureBackoff {
		defer i.mu.Unlock()
		return nil, i.lastErr
	}
	i.mu.Unlock()
	v, err := await(ctx, i.flight.DoChan("jwks", func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), azureFetchTimeout)
		defer cancel()
		var set jose.JSONWebKeySet
		err := getJSON(fctx, hc, i.jwksURI, &set)
		i.mu.Lock()
		defer i.mu.Unlock()
		if err != nil {
			i.failedAt, i.lastErr = time.Now(), err
			return nil, err
		}
		i.jwks, i.lastRefresh, i.failedAt, i.lastErr = &set, time.Now(), time.Time{}, nil
		return &set, nil
	}))
	if err != nil {
		return nil, err
	}
	return v.(*jose.JSONWebKeySet), nil
}

func lookupKey(set *jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	if set == nil {
		return nil
	}
	for _, k := range set.Key(kid) {
		if k.Use == "" || k.Use == "sig" {
			return &k
		}
	}
	return nil
}

// await waits for a shared fetch, or for ctx. The fetch itself runs to
// completion for the other callers.
func await(ctx context.Context, ch <-chan singleflight.Result) (any, error) {
	select {
	case r := <-ch:
		return r.Val, r.Err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// getJSON fetches u into out. Upstream error bodies are not echoed: the
// error reaches the enrolling client.
func getJSON(ctx context.Context, hc *http.Client, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", u, err)
	}
	return nil
}

// refuseDowngrade follows a redirect only to https or a loopback host.
func refuseDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return httpsOrLoopback(req.URL)
}

// httpsOrLoopback refuses plain http except to a loopback host (tests,
// a local proxy).
func httpsOrLoopback(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("must use https (got http for non-loopback host %q)", host)
	default:
		return fmt.Errorf("must use https (got %q)", u.Scheme)
	}
}

// CheckAzureMSITemplate refuses a template that uses {resource_name}
// without the rest of the resource ID. Names are unique only within a
// subscription, resource group, provider and type, so the name alone
// would let one identity take another's SPIFFE ID.
func CheckAzureMSITemplate(template string) error {
	if !strings.Contains(template, "{resource_name}") {
		return nil
	}
	var missing []string
	for _, p := range []string{"{subscription_id}", "{resource_group}", "{resource_provider}", "{resource_type}"} {
		if !strings.Contains(template, p) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("azure msi attest: template uses {resource_name} without %s; a resource name is unique only together with them", strings.Join(missing, ", "))
	}
	return nil
}

// RenderAzureMSISPIFFEID interpolates `{tenant_id}`, `{object_id}`,
// `{subscription_id}`, `{resource_group}`, `{resource_provider}`,
// `{resource_type}` and `{resource_name}` in template from verified
// claims. The last five come from `xms_mirid`; a template that uses
// them fails for a token without it.
func RenderAzureMSISPIFFEID(template string, c *AzureMSIClaims) (string, error) {
	if c == nil {
		return "", errors.New("azure msi attest: claims are nil")
	}
	if err := CheckAzureMSITemplate(template); err != nil {
		return "", err
	}
	return renderTemplate("azure msi attest", template, []struct{ placeholder, value string }{
		{"{tenant_id}", c.TenantID},
		{"{object_id}", c.ObjectID},
		{"{subscription_id}", c.SubscriptionID},
		{"{resource_group}", c.ResourceGroup},
		{"{resource_provider}", c.ResourceProvider},
		{"{resource_type}", c.ResourceType},
		{"{resource_name}", c.ResourceName},
	})
}
