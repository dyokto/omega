package api

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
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

// mayCreateJoinToken reports why the caller may not create a join token,
// or "" when it may. A token is worth an SVID for any SPIFFE ID in the
// trust domain, so under --require-auth only a --domain-root-admin may
// create one, as only it may change stored policies. Without
// --require-auth POST /v1/svid is open anyway and a token adds nothing.
func (s *Server) mayCreateJoinToken(caller string) string {
	if s.requireAuth && (caller == "" || !slices.Contains(s.domains.rootAdmins, caller)) {
		return "caller is not a --domain-root-admin"
	}
	return ""
}

func (s *Server) createJoinToken(w http.ResponseWriter, r *http.Request) {
	var req CreateJoinTokenRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	caller := CallerSPIFFEID(r.Context())
	if reason := s.mayCreateJoinToken(caller); reason != "" {
		s.audit(r.Context(), storage.AuditEvent{
			Kind: "join_token.create", Actor: caller, Subject: req.SPIFFEID, Decision: "deny",
			Payload: mustJSON(map[string]string{"reason": reason}),
		})
		writeErr(w, http.StatusForbidden, errors.New(reason))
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
	ttl := DefaultJoinTokenTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl <= 0 || ttl > MaxJoinTokenTTL {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("ttl_seconds must be between 1 and %d", int(MaxJoinTokenTTL/time.Second)))
		return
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

// attestJoinToken redeems a join token for an X.509-SVID. The CSR is
// checked before the token is spent, so a malformed request does not
// burn it; once spent, the token is gone even if issuance then fails,
// as SPIRE's join_token node attestor deletes it before signing.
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
	t, err := s.store.ConsumeJoinToken(r.Context(), tokenID, time.Now())
	switch {
	case errors.Is(err, storage.ErrJoinTokenInvalid):
		s.audit(r.Context(), storage.AuditEvent{
			Kind: "attest.join_token", Decision: "deny",
			Payload: mustJSON(map[string]string{"id": tokenID, "error": err.Error()}),
		})
		writeErr(w, http.StatusUnauthorized, err)
		return
	case errors.Is(err, storage.ErrNotLeader):
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	case err != nil:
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
	s.audit(r.Context(), storage.AuditEvent{
		Kind: "attest.join_token", Subject: id.String(), Decision: "ok",
		Payload: mustJSON(map[string]any{"id": tokenID, "created_by": t.CreatedBy, "not_after": svid.notAfter}),
	})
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
