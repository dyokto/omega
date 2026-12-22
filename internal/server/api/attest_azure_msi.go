package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/attest"
	"github.com/dyokto/omega/internal/server/metrics"
	"github.com/dyokto/omega/internal/server/storage"
)

// WithAzureMSIAttestor wires the Azure managed-identity attestor and the
// SPIFFE ID template rendered from a verified token. A nil attestor or
// an empty template leaves `POST /v1/attest/azure-msi` disabled (404).
func (s *Server) WithAzureMSIAttestor(a *attest.AzureMSIAttestor, template string) *Server {
	s.azureMSIAttestor = a
	s.azureMSITemplate = template
	return s
}

// AzureMSIAttestRequest is the request body for POST
// /v1/attest/azure-msi. Token is a Microsoft Entra ID access token the
// managed identity obtained for omega's audience.
type AzureMSIAttestRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"`
}

// AzureMSIAttestResponse mirrors K8sAttestResponse.
type AzureMSIAttestResponse struct {
	SPIFFEID  string    `json:"spiffe_id"`
	SVID      string    `json:"svid"`
	Bundle    string    `json:"bundle"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) attestAzureMSI(w http.ResponseWriter, r *http.Request) {
	if s.azureMSIAttestor == nil || s.azureMSITemplate == "" {
		writeErr(w, http.StatusNotFound, errors.New("azure msi attestation is not configured on this server (start omega server with --azure-msi-attest, --azure-msi-tenant and --azure-msi-audience)"))
		return
	}
	var req AzureMSIAttestRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	// refuse audits a failed enrollment of a token signed by an allowed
	// tenant as a deny: 401 for the token, 400 for a token that cannot be
	// issued for (template, trust domain, CSR), 502 for the CA. One
	// identity gets at most one row a minute, so a looped token cannot
	// grow the chain at will; the next row counts the ones held back.
	refuse := func(status int, err error, claims *attest.AzureMSIClaims) {
		key := "attest.azure_msi\x00" + claims.TenantID + "/" + claims.ObjectID
		if ok, suppressed := s.refusals.allow(key, time.Now()); ok {
			payload := map[string]any{
				"error": err.Error(), "status": status,
				"tenant_id": claims.TenantID, "object_id": claims.ObjectID,
			}
			if suppressed > 0 {
				payload["suppressed"] = suppressed
			}
			// The row is written even if the client has gone, as for the
			// ok row.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
			defer cancel()
			if aerr := s.appendAudit(ctx, storage.AuditEvent{Kind: "attest.azure_msi", Decision: "deny", Payload: mustJSON(payload)}); aerr != nil {
				// Kept for the next row, which is tried on the next
				// refusal (once a window on a follower).
				slog.Warn("azure msi refusal not audited; retrying on the next one", "object_id", claims.ObjectID, "err", aerr)
				metrics.AttestRefusalsUnaudited.WithLabelValues("azure_msi").Inc()
				s.refusals.unrecorded(key, suppressed+1, !errors.Is(aerr, storage.ErrNotLeader))
			}
		} else {
			metrics.AttestRefusalsUnaudited.WithLabelValues("azure_msi").Inc()
		}
		writeErr(w, status, err)
	}
	claims, err := s.azureMSIAttestor.Attest(r.Context(), req.Token)
	if err != nil {
		// Entra ID being unreachable is a 502 and not a security event.
		// A token not shown to come from an allowed tenant is counted,
		// not audited: the endpoint takes no credential, so anyone could
		// otherwise grow the audit chain without bound. Any other
		// rejected token is a deny.
		switch {
		case !errors.Is(err, attest.ErrMSITokenRejected):
			writeErr(w, http.StatusBadGateway, err)
		case claims == nil || errors.Is(err, attest.ErrMSITokenUntrusted):
			metrics.AttestRefusalsUnaudited.WithLabelValues("azure_msi").Inc()
			writeErr(w, http.StatusUnauthorized, err)
		default:
			refuse(http.StatusUnauthorized, err, claims)
		}
		return
	}
	idStr, err := attest.RenderAzureMSISPIFFEID(s.azureMSITemplate, claims)
	if err != nil {
		refuse(http.StatusBadRequest, err, claims)
		return
	}
	id, err := spiffeid.FromString(idStr)
	if err != nil {
		refuse(http.StatusBadRequest, fmt.Errorf("rendered spiffe id %q invalid: %w", idStr, err), claims)
		return
	}
	if !id.MemberOf(s.ca.TrustDomain()) {
		refuse(http.StatusBadRequest,
			fmt.Errorf("rendered spiffe id %q is not in trust domain %q (check --azure-msi-svid-template)", id, s.ca.TrustDomain()), claims)
		return
	}
	csr, err := parseAttestCSR(req.CSR)
	if err != nil {
		refuse(http.StatusBadRequest, err, claims)
		return
	}
	svid, err := s.ca.IssueSVID(id, csr)
	if err != nil {
		// The CSR was already checked, so this is the CA.
		refuse(http.StatusBadGateway, fmt.Errorf("issue svid: %w", err), claims)
		return
	}
	// An enrollment is not handed out without its audit record. The SVID
	// is already signed, so the record is written even if the client has
	// gone.
	finish, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if err := s.appendAudit(finish, storage.AuditEvent{
		Kind:     "attest.azure_msi",
		Subject:  id.String(),
		Decision: "ok",
		Payload: mustJSON(map[string]any{
			"tenant_id":   claims.TenantID,
			"object_id":   claims.ObjectID,
			"resource_id": claims.ResourceID,
			"issuer":      claims.Issuer,
			"audiences":   claims.Audience,
			"not_after":   svid.NotAfter,
		}),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("audit: %w", err))
		return
	}
	// Counted only once the SVID goes out with its audit row.
	metrics.SVIDIssued.WithLabelValues("x509").Inc()
	writeJSON(w, http.StatusOK, AzureMSIAttestResponse{
		SPIFFEID:  id.String(),
		SVID:      string(svid.CertPEM),
		Bundle:    string(svid.BundlePEM),
		ExpiresAt: svid.NotAfter,
	})
}
