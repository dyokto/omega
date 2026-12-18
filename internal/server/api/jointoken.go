package api

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/metrics"
	"github.com/dyokto/omega/internal/server/storage"
)

const (
	// DefaultJoinTokenTTL is how long a join token stays redeemable when
	// the request names no TTL; SPIRE's `token generate` uses the same.
	DefaultJoinTokenTTL = 10 * time.Minute
	// MaxJoinTokenTTL bounds a join token's lifetime. A token is a
	// bearer credential for an identity until it is used, so it is meant
	// to be handed over and redeemed, not kept.
	MaxJoinTokenTTL = 24 * time.Hour
)

// CreateJoinTokenRequest is the body of POST /v1/join-tokens.
type CreateJoinTokenRequest struct {
	// SPIFFEID is the identity the token is redeemed for.
	SPIFFEID   string `json:"spiffe_id"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// CreateJoinTokenResponse carries the token. It is shown once: the
// server keeps only its SHA-256, which is ID.
type CreateJoinTokenResponse struct {
	Token     string    `json:"token"`
	ID        string    `json:"id"`
	SPIFFEID  string    `json:"spiffe_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// JoinTokenAttestRequest is the body of POST /v1/attest/join-token.
type JoinTokenAttestRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"`
}

// JoinTokenAttestResponse is K8sAttestResponse for the join token path.
type JoinTokenAttestResponse struct {
	SPIFFEID  string    `json:"spiffe_id"`
	SVID      string    `json:"svid"`
	Bundle    string    `json:"bundle"`
	ExpiresAt time.Time `json:"expires_at"`
}

// WithJoinTokenIDPrefixes limits the SPIFFE IDs a join token may be
// created for to those under one of prefixes (each ending in "/"), e.g.
// spiffe://omega.local/nodes/. Under --require-auth join tokens are
// refused until at least one prefix is set, so a token cannot name an
// arbitrary identity in the trust domain.
func (s *Server) WithJoinTokenIDPrefixes(prefixes []string) *Server {
	s.joinTokenPrefixes = slices.Clone(prefixes)
	return s
}

// mayCreateJoinToken reports why the caller may not create a join token,
// or "" when it may. Under --require-auth only a --domain-root-admin may
// create one. Without --require-auth POST /v1/svid is open anyway and a
// token adds nothing.
func (s *Server) mayCreateJoinToken(caller string) string {
	if s.requireAuth && (caller == "" || !slices.Contains(s.domains.rootAdmins, caller)) {
		return "caller is not a --domain-root-admin"
	}
	return ""
}

// joinTokenIDRefusal reports why id may not be the identity a join token
// gives, or "". It is checked when the token is created and again when
// it is redeemed, so a token created before the configuration changed,
// or a row written behind the API, cannot give a refused identity.
//
// A token is a bearer credential for its identity, and the SVID it buys
// renews itself, so it must not name a principal that holds authority
// of its own: a root admin or a --ui-proxy. Under --require-auth the
// identity must also be under a --join-token-id-prefix, which an
// operator sets to the part of the trust domain that names nodes.
func (s *Server) joinTokenIDRefusal(id string) string {
	switch {
	case slices.Contains(s.domains.rootAdmins, id):
		return "spiffe_id is a --domain-root-admin"
	case slices.Contains(s.uiProxy.Proxies, id):
		return "spiffe_id is a --ui-proxy"
	case len(s.joinTokenPrefixes) == 0 && s.requireAuth:
		return "join tokens need --join-token-id-prefix under --require-auth"
	case len(s.joinTokenPrefixes) > 0 && !slices.ContainsFunc(s.joinTokenPrefixes, func(p string) bool { return strings.HasPrefix(id, p) }):
		return "spiffe_id is not under a --join-token-id-prefix"
	}
	return ""
}

func (s *Server) createJoinToken(w http.ResponseWriter, r *http.Request) {
	var req CreateJoinTokenRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	caller := CallerSPIFFEID(r.Context())
	deny := func(reason string) {
		s.audit(r.Context(), storage.AuditEvent{
			Kind: "join_token.create", Actor: caller, Subject: req.SPIFFEID, Decision: "deny",
			Payload: mustJSON(map[string]string{"reason": reason}),
		})
		writeErr(w, http.StatusForbidden, errors.New(reason))
	}
	if reason := s.mayCreateJoinToken(caller); reason != "" {
		deny(reason)
		return
	}
	id, err := spiffeid.FromString(req.SPIFFEID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("spiffe_id: %w", err))
		return
	}
	if !id.MemberOf(s.ca.TrustDomain()) {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("spiffe_id %q is not in trust domain %q", id, s.ca.TrustDomain()))
		return
	}
	if reason := s.joinTokenIDRefusal(id.String()); reason != "" {
		deny(reason)
		return
	}
	// Bound the integer before converting, so a huge value cannot wrap
	// around into the allowed range.
	if req.TTLSeconds < 0 || req.TTLSeconds > int(MaxJoinTokenTTL/time.Second) {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("ttl_seconds must be 0 (the default, %s) or between 1 and %d", DefaultJoinTokenTTL, int(MaxJoinTokenTTL/time.Second)))
		return
	}
	ttl := DefaultJoinTokenTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	now := time.Now().UTC()
	t := storage.JoinToken{
		ID: storage.JoinTokenID(secret), SPIFFEID: id.String(), CreatedBy: caller,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	ev := storage.AuditEvent{
		Kind: "join_token.create", Actor: caller, Subject: t.SPIFFEID, Decision: "ok",
		Payload: mustJSON(map[string]any{"id": t.ID, "expires_at": t.ExpiresAt}),
	}
	if s.auditFault != nil {
		if err := s.auditFault(ev); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Errorf("could not record join_token.create: %w", err))
			return
		}
	}
	if _, err := s.store.CreateJoinToken(r.Context(), t, ev); err != nil {
		if errors.Is(err, storage.ErrNotLeader) {
			w.Header().Set("Retry-After", "1")
			writeErr(w, http.StatusServiceUnavailable, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	metrics.AuditAppended.WithLabelValues(ev.Kind).Inc()
	writeJSON(w, http.StatusCreated, CreateJoinTokenResponse{Token: secret, ID: t.ID, SPIFFEID: t.SPIFFEID, ExpiresAt: t.ExpiresAt})
}

// errJoinTokenIDRefused is a stored token whose identity the current
// configuration no longer allows (joinTokenIDRefusal).
var errJoinTokenIDRefused = errors.New("join token refused")

// attestJoinToken redeems a join token for an X.509-SVID. The CSR is
// checked before the token is spent, so a malformed request does not
// burn it. Spending the token and its `ok` audit row commit together;
// once spent, the token is gone even if issuance then fails, as SPIRE's
// join_token node attestor deletes it before signing.
//
// The route is reachable without a client certificate, and a refused
// token stays in place (an unverified row for inspection, a refused
// identity rolled back), so it could be replayed. Refusals are therefore
// audited at most once per refusalAuditWindow for each kind (unknown or
// expired, unverified, refused identity), counting the ones in between;
// the storage layer also logs every unverified row.
func (s *Server) attestJoinToken(w http.ResponseWriter, r *http.Request) {
	var req JoinTokenAttestRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeErr(w, http.StatusBadRequest, errors.New("token is required"))
		return
	}
	csr, err := parseCSRPEM(req.CSR)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	tokenID := storage.JoinTokenID(req.Token)
	var refused string
	t, _, err := s.store.ConsumeJoinToken(r.Context(), tokenID, time.Now(), func(t storage.JoinToken) (storage.AuditEvent, error) {
		if refused = s.joinTokenIDRefusal(t.SPIFFEID); refused != "" {
			return storage.AuditEvent{}, errJoinTokenIDRefused
		}
		ev := storage.AuditEvent{
			Kind: "attest.join_token", Subject: t.SPIFFEID, Decision: "ok",
			Payload: mustJSON(map[string]any{"id": tokenID, "created_by": t.CreatedBy}),
		}
		if s.auditFault != nil {
			if err := s.auditFault(ev); err != nil {
				return storage.AuditEvent{}, err
			}
		}
		return ev, nil
	})
	switch {
	case err == nil:
		metrics.AuditAppended.WithLabelValues("attest.join_token").Inc()
	case errors.Is(err, storage.ErrJoinTokenInvalid):
		s.auditLimited(r.Context(), "attest.join_token\x00invalid", storage.AuditEvent{Kind: "attest.join_token", Decision: "deny"},
			map[string]any{"id": tokenID, "error": err.Error()})
		writeErr(w, http.StatusUnauthorized, err)
		return
	case errors.Is(err, storage.ErrJoinTokenUnverified):
		slog.Warn("join token row failed its MAC check", "id", tokenID)
		s.auditLimited(r.Context(), "attest.join_token\x00unverified", storage.AuditEvent{Kind: "attest.join_token", Decision: "deny"},
			map[string]any{"id": tokenID, "error": err.Error()})
		writeErr(w, http.StatusUnauthorized, storage.ErrJoinTokenInvalid)
		return
	case errors.Is(err, errJoinTokenIDRefused):
		s.auditLimited(r.Context(), "attest.join_token\x00refused", storage.AuditEvent{Kind: "attest.join_token", Decision: "deny"},
			map[string]any{"id": tokenID, "error": refused})
		writeErr(w, http.StatusForbidden, errors.New(refused))
		return
	case errors.Is(err, storage.ErrNotLeader):
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	default:
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	id, err := spiffeid.FromString(t.SPIFFEID)
	if err == nil && !id.MemberOf(s.ca.TrustDomain()) {
		err = fmt.Errorf("spiffe id %q is not in trust domain %q", t.SPIFFEID, s.ca.TrustDomain())
	}
	var svid *svidResult
	if err == nil {
		svid, err = s.issueFromCSR(id, csr)
	}
	if err != nil {
		s.audit(r.Context(), storage.AuditEvent{
			Kind: "attest.join_token", Subject: t.SPIFFEID, Decision: "error",
			Payload: mustJSON(map[string]string{"id": tokenID, "error": "token spent, issuance failed: " + err.Error()}),
		})
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("the join token was spent but issuance failed: %w", err))
		return
	}
	writeJSON(w, http.StatusOK, JoinTokenAttestResponse{
		SPIFFEID: id.String(), SVID: svid.cert, Bundle: svid.bundle, ExpiresAt: svid.notAfter,
	})
}

type svidResult struct {
	cert, bundle string
	notAfter     time.Time
}

func (s *Server) issueFromCSR(id spiffeid.ID, csr *x509.CertificateRequest) (*svidResult, error) {
	svid, err := s.ca.IssueSVID(id, csr)
	if err != nil {
		return nil, err
	}
	metrics.SVIDIssued.WithLabelValues("x509").Inc()
	return &svidResult{cert: string(svid.CertPEM), bundle: string(svid.BundlePEM), notAfter: svid.NotAfter}, nil
}

// parseCSRPEM decodes and checks the signature of a PEM CSR.
func parseCSRPEM(s string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("csr: invalid PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("csr: parse: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("csr: signature: %w", err)
	}
	return csr, nil
}
