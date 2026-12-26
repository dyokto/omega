// Package workloadapi implements the SPIFFE Workload API server side
// that runs inside `omega agent`.
//
// X509: FetchX509SVID attests the peer (through the optional workload
// attestor, else via its UID and the agent's mapping) and serves an
// X.509-SVID. The first call hits the control plane to issue a fresh
// certificate; subsequent calls are served from a per-identity cache. The
// stream stays open and sends a new SVID at the cert's mid-life refresh
// point. While the control plane cannot issue one, the cached SVID is
// served until it expires; after a refusal it is not.
//
// JWT: FetchJWTSVID forwards an audience-bound JWT-SVID issuance
// request to the control plane and returns one signed JWT per attested
// peer. JWT-SVIDs are not cached (they are short-lived and audience-
// specific). FetchJWTBundles streams the trust domain's JWKS, and
// ValidateJWTSVID verifies a token locally against that JWKS.
package workloadapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	workloadpb "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/dyokto/omega/internal/agent/attestor"
	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
)

// DefaultTrustDomain is the control plane's default --trust-domain.
const DefaultTrustDomain = "omega.local"

// Mapping maps a peer UID to the SPIFFE ID the agent will request on
// its behalf.
type Mapping map[uint32]string

// WorkloadAttestor resolves a peer process to the SPIFFE ID the agent
// requests on its behalf, ahead of the UID mapping. ok is false when
// the process is outside what the attestor covers (a host process for
// the Kubernetes attestor), and the UID mapping then applies.
type WorkloadAttestor interface {
	Attest(ctx context.Context, pid int32) (spiffeID string, ok bool, err error)
}

// svidEntry is one cached, kernel-attested SVID for a UID.
type svidEntry struct {
	spiffeID string
	// svidDER is the leaf and any intermediates, bundleDER every trusted
	// CA, each as concatenated DER as the Workload API carries them.
	svidDER   []byte
	bundleDER []byte
	// thumbprint is the leaf's x5t#S256.
	thumbprint string
	keyDER     []byte
	notBefore  time.Time
	notAfter   time.Time
}

// refreshAt returns the moment past which we should re-issue. We
// refresh at the midpoint of validity so a workload always holds a
// cert with at least ~half its lifetime remaining.
func (e *svidEntry) refreshAt() time.Time {
	return e.notBefore.Add(e.notAfter.Sub(e.notBefore) / 2)
}

func (e *svidEntry) stale(now time.Time) bool {
	return !now.Before(e.refreshAt())
}

// svidRetryInterval is how often an open stream asks for a new SVID while
// the control plane fails to issue one, as the agent does for its own.
const svidRetryInterval = 10 * time.Second

// svidRefreshTimeout bounds a refresh that has a cached SVID to fall back
// on.
const svidRefreshTimeout = 10 * time.Second

// jwksCacheTTL bounds how long the agent serves a stale JWKS to
// `ValidateJWTSVID` and `FetchJWTBundles` callers before re-fetching
// `/v1/jwt/bundle` from the control plane. One minute is a balance
// between picking up CA key rotations promptly (the control plane
// rotates rarely; one-minute lag on rotation is invisible to
// running workloads) and coalescing the burst of validations that
// happens after a workload restart.
const jwksCacheTTL = time.Minute

// bundlePollInterval is how often an open bundle stream looks for a
// changed bundle, and how long the X.509 bundles are cached. The streams
// of one agent share the caches, so it asks the control plane once per
// interval however many workloads are connected.
const bundlePollInterval = jwksCacheTTL

type Server struct {
	workloadpb.UnimplementedSpiffeWorkloadAPIServer
	serverURL string
	mapping   Mapping
	attestor  WorkloadAttestor
	// deniedErr tells which attestor errors refuse the workload
	// (PermissionDenied) rather than report a transient failure.
	deniedErr error
	ownID     string
	// trustDomain is the one the control plane issues in. It keys the
	// JWT bundle, and the X.509 bundle of a control plane without
	// /v1/federation/bundles.
	trustDomain string
	httpClient  *http.Client
	now         func() time.Time
	svidRetry   time.Duration
	bundlePoll  time.Duration

	// cache holds one SVID per attested identity: "uid:<n>" for the UID
	// mapping, "id:<spiffe-id>" for the workload attestor, whose
	// workloads with the same SPIFFE ID share one SVID.
	mu    sync.Mutex
	cache map[string]*svidEntry

	// bundlesMu guards the last X.509 bundles the control plane gave.
	bundlesMu     sync.Mutex
	bundles       map[string][]byte
	bundlesExpiry time.Time

	// jwksMu guards `jwks`. Released across the control-plane fetch
	// in cachedJWKS, mirroring the getOrRefresh pattern below: the
	// trade-off is that two cold-start callers may both fetch, which
	// is fine for a per-node agent. The win is that a slow or
	// unresponsive control plane does NOT block cache-hit callers
	// for the duration of one in-flight refresh.
	jwksMu sync.Mutex
	jwks   *jwksSnapshot
}

// jwksSnapshot is the cached projection of `/v1/jwt/bundle`. raw is
// what FetchJWTBundles streams back; keys is the parsed map used by
// validateAgainstJWKS. Both are computed at fetch time so a hot
// validation path does not re-parse JSON or re-derive curve points on
// every RPC.
type jwksSnapshot struct {
	raw    []byte
	keys   map[string]identity.JWTVerificationKey
	expiry time.Time
}

// WithTransport replaces the base transport used to reach the control
// plane, for example one carrying the agent's mTLS client certificate.
func (s *Server) WithTransport(rt http.RoundTripper) *Server {
	s.httpClient = &http.Client{Transport: otelhttp.NewTransport(rt)}
	return s
}

func NewServer(serverURL string, mapping Mapping) *Server {
	return &Server{
		serverURL:   strings.TrimRight(serverURL, "/"),
		mapping:     mapping,
		trustDomain: DefaultTrustDomain,
		// otelhttp.NewTransport propagates W3C TraceContext from the
		// agent's gRPC span (server-side otelgrpc handler) into the HTTP
		// call to the control plane, so issuance shows as one trace.
		httpClient: &http.Client{Transport: otelhttp.NewTransport(http.DefaultTransport)},
		now:        time.Now,
		svidRetry:  svidRetryInterval,
		bundlePoll: bundlePollInterval,
		cache:      map[string]*svidEntry{},
	}
}

// WithWorkloadAttestor consults a ahead of the UID mapping for every
// peer. Errors that wrap denied are answered with PermissionDenied,
// any other with Unavailable.
func (s *Server) WithWorkloadAttestor(a WorkloadAttestor, denied error) *Server {
	s.attestor = a
	s.deniedErr = denied
	return s
}

// WithOwnID sets the agent's own SPIFFE ID (from --client-cert). A
// workload attested to it is refused: the server lets any caller renew
// its own identity, so without this check the agent would hand its own
// SVID, and its scope, to that workload.
func (s *Server) WithOwnID(id string) *Server {
	s.ownID = id
	return s
}

// WithTrustDomain sets the trust domain the control plane issues in, in
// place of DefaultTrustDomain.
func (s *Server) WithTrustDomain(td string) *Server {
	s.trustDomain = td
	return s
}

// resolve attests the peer and returns its cache key and SPIFFE ID.
func (s *Server) resolve(ctx context.Context, creds attestor.Creds) (key, spiffeID string, err error) {
	key, spiffeID, err = s.attest(ctx, creds)
	if err == nil && s.ownID != "" && spiffeID == s.ownID {
		return "", "", status.Errorf(codes.PermissionDenied, "%s is the agent's own identity; it is not issued to a workload", spiffeID)
	}
	return key, spiffeID, err
}

func (s *Server) attest(ctx context.Context, creds attestor.Creds) (key, spiffeID string, err error) {
	if s.attestor != nil {
		id, ok, err := s.attestor.Attest(ctx, creds.PID)
		if err != nil {
			code := codes.Unavailable
			if s.deniedErr != nil && errors.Is(err, s.deniedErr) {
				code = codes.PermissionDenied
			}
			return "", "", status.Errorf(code, "attest pid=%d: %v", creds.PID, err)
		}
		if ok {
			return "id:" + id, id, nil
		}
	}
	id, ok := s.mapping[creds.UID]
	if !ok {
		return "", "", status.Errorf(codes.PermissionDenied, "no SVID mapping for uid=%d", creds.UID)
	}
	return fmt.Sprintf("uid:%d", creds.UID), id, nil
}

func (s *Server) FetchX509SVID(_ *workloadpb.X509SVIDRequest, stream workloadpb.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	ctx := stream.Context()
	creds, err := credsFromContext(ctx)
	if err != nil {
		return err
	}
	key, spiffeID, err := s.resolve(ctx, creds)
	if err != nil {
		return err
	}

	var sent *svidEntry
	for {
		entry, err := s.getOrRefresh(ctx, key, spiffeID)
		if err != nil {
			return err
		}
		if entry == sent {
			// Still the SVID the workload holds: the refresh failed.
			if !sleep(ctx, min(s.svidRetry, time.Until(entry.notAfter))) {
				return nil
			}
			continue
		}
		if err := stream.Send(&workloadpb.X509SVIDResponse{
			Svids: []*workloadpb.X509SVID{{
				SpiffeId:    entry.spiffeID,
				X509Svid:    entry.svidDER,
				X509SvidKey: entry.keyDER,
				Bundle:      entry.bundleDER,
			}},
		}); err != nil {
			return err
		}
		sent = entry
		if !sleep(ctx, max(time.Until(entry.refreshAt()), time.Second)) {
			return nil
		}
	}
}

// sleep waits for d and reports false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (s *Server) FetchX509Bundles(_ *workloadpb.X509BundlesRequest, stream workloadpb.SpiffeWorkloadAPI_FetchX509BundlesServer) error {
	ctx := stream.Context()
	var sent map[string][]byte
	for {
		bundles, err := s.x509Bundles(ctx)
		if err != nil && sent == nil {
			return err
		}
		// On a later failure the workload keeps the bundles it has.
		if err == nil && (sent == nil || !maps.EqualFunc(bundles, sent, bytes.Equal)) {
			if err := stream.Send(&workloadpb.X509BundlesResponse{Bundles: bundles}); err != nil {
				return err
			}
			sent = bundles
		}
		if !sleep(ctx, s.bundlePoll) {
			return nil
		}
	}
}

// x509Bundles returns the bundle of every trust domain, at most
// bundlePoll old while the control plane answers, and else the last ones
// it gave, however old: workloads on an open stream hold them anyway, and
// without them could verify no peer. A CA distrusted during an outage thus
// stays trusted until the control plane answers.
func (s *Server) x509Bundles(ctx context.Context) (map[string][]byte, error) {
	s.bundlesMu.Lock()
	last, expiry := s.bundles, s.bundlesExpiry
	s.bundlesMu.Unlock()
	if last != nil && s.now().Before(expiry) {
		return last, nil
	}
	bundles, err := s.fetchFederationBundles(ctx)
	if err != nil {
		if last != nil && !errors.Is(err, errNoFederation) {
			return s.keepBundles(last, err), nil
		}
		// Older control plane without /v1/federation/bundles: fall back
		// to the single-domain /v1/bundle source so non-federated agents
		// keep working. Also when the federated bundles cannot be read
		// and none were before, but then ask for them again next time.
		bundleDER, ferr := s.fetchBundle(ctx)
		if ferr != nil {
			if last != nil {
				return s.keepBundles(last, ferr), nil
			}
			return nil, ferr
		}
		bundles = map[string][]byte{s.trustDomain: bundleDER}
		if !errors.Is(err, errNoFederation) {
			return bundles, nil
		}
	}
	s.bundlesMu.Lock()
	s.bundles, s.bundlesExpiry = bundles, s.now().Add(s.bundlePoll)
	s.bundlesMu.Unlock()
	return bundles, nil
}

// keepBundles puts off the next request by bundlePoll, so that all streams
// together still ask once per interval while the control plane fails.
func (s *Server) keepBundles(last map[string][]byte, err error) map[string][]byte {
	slog.Warn("workload api: refreshing the trust bundles failed; serving the last ones", "err", err)
	s.bundlesMu.Lock()
	defer s.bundlesMu.Unlock()
	s.bundlesExpiry = s.now().Add(s.bundlePoll)
	return last
}

// FetchJWTSVID issues a single JWT-SVID for the attested peer and the
// requested audience. The peer's SPIFFE ID is taken from the agent's
// mapping; req.SpiffeId, if present, must match.
func (s *Server) FetchJWTSVID(ctx context.Context, req *workloadpb.JWTSVIDRequest) (*workloadpb.JWTSVIDResponse, error) {
	creds, err := credsFromContext(ctx)
	if err != nil {
		return nil, err
	}
	key, spiffeID, err := s.resolve(ctx, creds)
	if err != nil {
		return nil, err
	}
	if req.SpiffeId != "" && req.SpiffeId != spiffeID {
		return nil, status.Errorf(codes.PermissionDenied, "spiffe_id %q is not assigned to this workload", req.SpiffeId)
	}
	if len(req.Audience) == 0 {
		return nil, status.Error(codes.InvalidArgument, "audience is required")
	}
	// RFC 8705: bind the JWT-SVID to the same X.509-SVID the workload
	// will present over mTLS. We make sure the cert is cached so the
	// workload's first call (X.509 or JWT) primes the entry.
	entry, err := s.getOrRefresh(ctx, key, spiffeID)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(api.IssueJWTSVIDRequest{
		SPIFFEID:           spiffeID,
		Audience:           req.Audience,
		BindCertThumbprint: entry.thumbprint,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal req: %v", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.serverURL+"/v1/svid/jwt", bytes.NewReader(body))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "new req: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "control plane: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, status.Errorf(issuanceCode(resp.StatusCode), "control plane %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out api.IssueJWTSVIDResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, status.Errorf(codes.Internal, "decode response: %v", err)
	}
	return &workloadpb.JWTSVIDResponse{
		Svids: []*workloadpb.JWTSVID{{
			SpiffeId: out.SPIFFEID,
			Svid:     out.Token,
		}},
	}, nil
}

// FetchJWTBundles sends the control plane's JWKS, keyed by the trust domain,
// and again when it changes, until the workload closes the stream.
func (s *Server) FetchJWTBundles(_ *workloadpb.JWTBundlesRequest, stream workloadpb.SpiffeWorkloadAPI_FetchJWTBundlesServer) error {
	ctx := stream.Context()
	var sent []byte
	for {
		snap, err := s.cachedJWKS(ctx)
		if err != nil && sent == nil {
			return err
		}
		// On a later failure the workload keeps the bundle it has.
		if err == nil && !bytes.Equal(snap.raw, sent) {
			if err := stream.Send(&workloadpb.JWTBundlesResponse{
				Bundles: map[string][]byte{"spiffe://" + s.trustDomain: snap.raw},
			}); err != nil {
				return err
			}
			sent = snap.raw
		}
		if !sleep(ctx, s.bundlePoll) {
			return nil
		}
	}
}

// ValidateJWTSVID verifies the token locally against the JWKS pulled
// from the control plane and returns its SPIFFE ID and claims.
func (s *Server) ValidateJWTSVID(ctx context.Context, req *workloadpb.ValidateJWTSVIDRequest) (*workloadpb.ValidateJWTSVIDResponse, error) {
	if req.Audience == "" {
		return nil, status.Error(codes.InvalidArgument, "audience is required")
	}
	if req.Svid == "" {
		return nil, status.Error(codes.InvalidArgument, "svid is required")
	}
	id, claims, err := validateAgainstJWKS(ctx, s, req.Svid, req.Audience)
	if err != nil {
		return nil, err
	}
	pbClaims, err := structFromMap(claims)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "claims: %v", err)
	}
	return &workloadpb.ValidateJWTSVIDResponse{
		SpiffeId: id,
		Claims:   pbClaims,
	}, nil
}

// getOrRefresh returns an SVID for the (key, spiffeID) pair, reissuing
// through the control plane if the cached one is missing or past its
// refresh time. If the control plane refuses, the cached one is dropped;
// if it fails in any other way, the cached one is returned for as long as
// it is valid. The cache lock is released across the network call so a
// slow control plane doesn't block other workloads; the cost is that two
// concurrent requests for the same fresh-needed entry may both hit the
// control plane. Acceptable trade-off given how rare a concurrent miss
// for the same key is in practice.
func (s *Server) getOrRefresh(ctx context.Context, cacheKey, spiffeID string) (*svidEntry, error) {
	s.mu.Lock()
	cached, ok := s.cache[cacheKey]
	s.mu.Unlock()
	if !ok || cached.spiffeID != spiffeID {
		cached = nil
	}
	if cached != nil && !cached.stale(s.now()) {
		return cached, nil
	}

	issueCtx := ctx
	if cached != nil {
		// A control plane that hangs must not keep a workload waiting
		// for an SVID the agent holds.
		var cancel context.CancelFunc
		issueCtx, cancel = context.WithTimeout(ctx, svidRefreshTimeout)
		defer cancel()
	}
	entry, err := s.issue(issueCtx, spiffeID)
	if status.Code(err) == codes.PermissionDenied {
		s.mu.Lock()
		delete(s.cache, cacheKey)
		s.mu.Unlock()
		return nil, err
	}
	if err != nil {
		if cached == nil || !s.now().Before(cached.notAfter) {
			return nil, err
		}
		slog.Warn("workload api: refreshing an SVID failed; serving the cached one until it expires", "spiffe_id", spiffeID, "expires", cached.notAfter, "err", err)
		return cached, nil
	}
	s.mu.Lock()
	s.cache[cacheKey] = entry
	s.mu.Unlock()
	return entry, nil
}

// issue asks the control plane for a fresh SVID.
func (s *Server) issue(ctx context.Context, spiffeID string) (*svidEntry, error) {
	resp, key, err := s.requestSVID(ctx, spiffeID)
	if err != nil {
		return nil, err
	}
	svidDER, leaf, err := pemCertsToDER([]byte(resp.SVID))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "svid: %v", err)
	}
	bundleDER, _, err := pemCertsToDER([]byte(resp.Bundle))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "bundle: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal key: %v", err)
	}
	return &svidEntry{
		spiffeID:   spiffeID,
		svidDER:    svidDER,
		bundleDER:  bundleDER,
		thumbprint: certThumbprintS256(leaf.Raw),
		keyDER:     keyDER,
		notBefore:  leaf.NotBefore,
		notAfter:   leaf.NotAfter,
	}, nil
}

// issuanceCode maps the control plane's answer to an SVID request onto
// the status the workload sees: a refusal (the agent may not obtain the
// identity, see --agent-scope) is PermissionDenied, anything else Internal.
func issuanceCode(httpStatus int) codes.Code {
	if httpStatus == http.StatusForbidden || httpStatus == http.StatusUnauthorized {
		return codes.PermissionDenied
	}
	return codes.Internal
}

func (s *Server) requestSVID(ctx context.Context, spiffeID string) (*api.IssueSVIDResponse, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, status.Errorf(codes.Internal, "gen key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, status.Errorf(codes.Internal, "create csr: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	body, err := json.Marshal(api.IssueSVIDRequest{SPIFFEID: spiffeID, CSR: string(csrPEM)})
	if err != nil {
		return nil, nil, status.Errorf(codes.Internal, "marshal req: %v", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.serverURL+"/v1/svid", bytes.NewReader(body))
	if err != nil {
		return nil, nil, status.Errorf(codes.Internal, "new req: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return nil, nil, status.Errorf(codes.Unavailable, "control plane: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, nil, status.Errorf(issuanceCode(resp.StatusCode), "control plane %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out api.IssueSVIDResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, nil, status.Errorf(codes.Internal, "decode response: %v", err)
	}
	return &out, key, nil
}

// fetchFederationBundles asks the control plane for the merged trust
// bundle map (own trust domain + every --federate-with peer that has
// successfully exchanged bundles). Returns ErrNoFederation when the
// control plane does not expose the endpoint so the caller can fall
// back to the single-domain /v1/bundle path.
func (s *Server) fetchFederationBundles(ctx context.Context) (map[string][]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.serverURL+"/v1/federation/bundles", nil)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "new req: %v", err)
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "control plane: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNoFederation
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, status.Errorf(codes.Internal, "federation fetch %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		TrustDomains map[string]string `json:"trust_domains"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, status.Errorf(codes.Internal, "decode federation: %v", err)
	}
	bundles := make(map[string][]byte, len(out.TrustDomains))
	for td, pemStr := range out.TrustDomains {
		der, _, err := pemCertsToDER([]byte(pemStr))
		if err != nil {
			// One peer's bad bundle must not withhold the others.
			slog.Warn("workload api: leaving out a trust domain whose bundle cannot be read", "trust_domain", td, "err", err)
			continue
		}
		bundles[td] = der
	}
	if len(bundles) == 0 {
		if len(out.TrustDomains) > 0 {
			return nil, status.Error(codes.Internal, "federation: no trust domain's bundle can be read")
		}
		return nil, errNoFederation
	}
	return bundles, nil
}

var errNoFederation = errors.New("control plane has no federation endpoint")

func (s *Server) fetchBundle(ctx context.Context) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.serverURL+"/v1/bundle", nil)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "new req: %v", err)
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "control plane: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, status.Errorf(codes.Internal, "bundle fetch %d", resp.StatusCode)
	}
	der, _, err := pemCertsToDER(body)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "bundle: %v", err)
	}
	return der, nil
}

func credsFromContext(ctx context.Context) (attestor.Creds, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return attestor.Creds{}, status.Error(codes.Internal, "no peer info on context")
	}
	creds, ok := attestor.CredsFromAddr(p.Addr)
	if !ok {
		return attestor.Creds{}, status.Error(codes.PermissionDenied, "peer is not UID-attested (not connected via omega agent listener)")
	}
	return creds, nil
}

// cachedJWKS returns the JWKS snapshot, serving the in-memory cache
// when it is fresh. On a miss the lock is released across the
// control-plane fetch (same pattern as getOrRefresh) so cache-hit
// callers are never blocked by a slow upstream; concurrent
// refreshes may both fetch, the last write wins, both observers
// end up with valid snapshots.
//
// The parsed `keys` field is populated alongside the raw bytes so
// validateAgainstJWKS never re-parses on a hot path.
func (s *Server) cachedJWKS(ctx context.Context) (*jwksSnapshot, error) {
	s.jwksMu.Lock()
	if s.jwks != nil && s.now().Before(s.jwks.expiry) {
		snap := s.jwks
		s.jwksMu.Unlock()
		return snap, nil
	}
	s.jwksMu.Unlock()

	body, err := s.fetchJWTBundle(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "parse jwks: %v", err)
	}
	snap := &jwksSnapshot{
		raw:    body,
		keys:   keys,
		expiry: s.now().Add(jwksCacheTTL),
	}
	s.jwksMu.Lock()
	s.jwks = snap
	s.jwksMu.Unlock()
	return snap, nil
}

func (s *Server) fetchJWTBundle(ctx context.Context) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.serverURL+"/v1/jwt/bundle", nil)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "new req: %v", err)
	}
	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "control plane: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, status.Errorf(codes.Internal, "jwt bundle fetch %d", resp.StatusCode)
	}
	return body, nil
}

func validateAgainstJWKS(ctx context.Context, s *Server, token, audience string) (string, map[string]any, error) {
	snap, err := s.cachedJWKS(ctx)
	if err != nil {
		return "", nil, err
	}
	keySet := snap.keys
	parsed, err := jwt.ParseSigned(token, identity.JWTSVIDAlgs)
	if err != nil {
		return "", nil, status.Errorf(codes.InvalidArgument, "parse jwt: %v", err)
	}
	if len(parsed.Headers) == 0 {
		return "", nil, status.Error(codes.InvalidArgument, "jwt has no header")
	}
	// The control plane signs delegated access tokens (typ at+jwt, whose
	// sub is the person an agent acts for) with the same keys, so the
	// typ check is what keeps one from validating as that person.
	if err := identity.CheckJWTSVIDType(parsed); err != nil {
		return "", nil, status.Errorf(codes.PermissionDenied, "%v", err)
	}
	kid := parsed.Headers[0].KeyID
	key, ok := keySet[kid]
	if !ok {
		return "", nil, status.Errorf(codes.PermissionDenied, "unknown kid %q", kid)
	}
	if alg := parsed.Headers[0].Algorithm; alg != string(key.Alg) {
		return "", nil, status.Errorf(codes.PermissionDenied, "jwt alg %q does not match the %s key %q", alg, key.Alg, kid)
	}
	var claims jwt.Claims
	var raw map[string]any
	if err := parsed.Claims(key.Key, &claims, &raw); err != nil {
		return "", nil, status.Errorf(codes.PermissionDenied, "verify: %v", err)
	}
	// go-jose skips the expiry check when exp is absent, which would make
	// such a token valid forever; JWT-SVIDs must carry exp, and the
	// control plane already refuses one without it.
	if claims.Expiry == nil {
		return "", nil, status.Error(codes.PermissionDenied, "jwt is missing the required exp claim")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{
		AnyAudience: jwt.Audience{audience},
		Time:        time.Now(),
	}, 30*time.Second); err != nil {
		return "", nil, status.Errorf(codes.PermissionDenied, "validate: %v", err)
	}
	return claims.Subject, raw, nil
}

// parseJWKS reads the control plane's /v1/jwt/bundle into the keys the
// agent verifies JWT-SVIDs with. It accepts the same signing keys the
// control plane does (EC P-256, EC P-384, RSA) through the same parser, so
// an upstream SPIRE whose JWT key is RSA validates here too. Keys it does
// not consume are skipped; a recognised key that cannot be decoded is an
// error.
func parseJWKS(raw []byte) (map[string]identity.JWTVerificationKey, error) {
	var jwks struct {
		Keys []identity.JWK `json:"keys"`
	}
	if err := json.Unmarshal(raw, &jwks); err != nil {
		return nil, err
	}
	out := make(map[string]identity.JWTVerificationKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		key, ok, err := identity.ParseJWTSigningKey(k)
		if !ok {
			continue
		}
		if err != nil {
			return nil, err
		}
		// The control plane already refuses both; checking again keeps a
		// token from being verified against whichever duplicate came last.
		if k.Kid == "" {
			return nil, errors.New("jwks signing key has no kid")
		}
		if _, dup := out[k.Kid]; dup {
			return nil, fmt.Errorf("jwks has duplicate kid %q", k.Kid)
		}
		out[k.Kid] = key
	}
	return out, nil
}

func structFromMap(m map[string]any) (*structpb.Struct, error) {
	if m == nil {
		return nil, nil
	}
	return structpb.NewStruct(m)
}

// certThumbprintS256 is the RFC 8705 cnf.x5t#S256 value: SHA-256 over
// the DER-encoded certificate, base64url without padding.
func certThumbprintS256(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pemCertsToDER returns every certificate in raw as concatenated DER, the
// form the Workload API carries chains and bundles in, and the first one
// parsed. A bundle holds more than one CA during a CA rotation, or when
// the issuer publishes its chain. An SVID comes leaf first, so first is the
// leaf. A damaged block, or one that is not a certificate, is an error: a
// bundle is not served with CAs missing.
func pemCertsToDER(raw []byte) (der []byte, first *x509.Certificate, err error) {
	// pem.Decode skips a block it cannot decode, so count them up front.
	want, got := bytes.Count(raw, []byte("-----BEGIN ")), 0
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse certificate: %w", err)
		}
		if first == nil {
			first = cert
		}
		der = append(der, block.Bytes...)
		got++
	}
	if first == nil {
		return nil, nil, errors.New("no PEM certificate")
	}
	if got != want {
		return nil, nil, fmt.Errorf("decoded %d of %d PEM blocks", got, want)
	}
	return der, first, nil
}

var _ workloadpb.SpiffeWorkloadAPIServer = (*Server)(nil)
