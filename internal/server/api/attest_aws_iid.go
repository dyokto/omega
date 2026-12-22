package api

import (
	"context"
	"crypto/x509"
	"encoding/pem"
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

// attestedNodeKindAWSIID keys AWS instances in storage.ClaimAttestedNode.
const attestedNodeKindAWSIID = "aws_iid"

// WithAWSIIDAttestor wires the EC2 instance identity document attestor
// and the SPIFFE ID template rendered from a verified document. A nil
// attestor or an empty template leaves `POST /v1/attest/aws-iid`
// disabled (404).
func (s *Server) WithAWSIIDAttestor(a *attest.AWSIIDAttestor, template string) *Server {
	s.awsIIDAttestor = a
	s.awsIIDTemplate = template
	return s
}

// AWSIIDAttestRequest is the request body for POST /v1/attest/aws-iid.
// RSA2048 is the body of IMDS
// `/latest/dynamic/instance-identity/rsa2048` (base64, the PEM armor is
// optional); the document is the PKCS #7 content, so it is not sent
// separately.
type AWSIIDAttestRequest struct {
	RSA2048 string `json:"rsa2048"`
	CSR     string `json:"csr"`
}

// AWSIIDAttestResponse mirrors K8sAttestResponse.
type AWSIIDAttestResponse struct {
	SPIFFEID  string    `json:"spiffe_id"`
	SVID      string    `json:"svid"`
	Bundle    string    `json:"bundle"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) attestAWSIID(w http.ResponseWriter, r *http.Request) {
	if s.awsIIDAttestor == nil || s.awsIIDTemplate == "" {
		writeErr(w, http.StatusNotFound, errors.New("aws iid attestation is not configured on this server (start omega server with --aws-iid-attest and --aws-iid-cert / --aws-iid-account)"))
		return
	}
	var req AWSIIDAttestRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	// refuse audits a failed enrollment of a document from an allowed
	// account as a deny and answers with status: 401 for the document
	// itself, 400 for a document that cannot be issued for (template,
	// trust domain, CSR), 502 for the CA. One instance gets at most one
	// row a minute, so a replayed document cannot grow the chain at
	// will; the next row counts the ones held back.
	refuse := func(ctx context.Context, status int, err error, claims *attest.AWSIIDClaims) {
		key := "attest.aws_iid\x00" + claims.AccountID + "/" + claims.Region + "/" + claims.InstanceID
		if ok, suppressed := s.refusals.allow(key, time.Now()); ok {
			payload := map[string]any{
				"error": err.Error(), "status": status,
				"account_id": claims.AccountID, "region": claims.Region, "instance_id": claims.InstanceID,
			}
			if suppressed > 0 {
				payload["suppressed"] = suppressed
			}
			if aerr := s.appendAudit(ctx, storage.AuditEvent{Kind: "attest.aws_iid", Decision: "deny", Payload: mustJSON(payload)}); aerr != nil {
				// Kept for the next row, which is tried on the next
				// refusal (once a window on a follower).
				slog.Warn("aws iid refusal not audited; retrying on the next one", "instance", claims.InstanceID, "err", aerr)
				metrics.AttestRefusalsUnaudited.WithLabelValues("aws_iid").Inc()
				s.refusals.unrecorded(key, suppressed+1, !errors.Is(aerr, storage.ErrNotLeader))
			}
		} else {
			metrics.AttestRefusalsUnaudited.WithLabelValues("aws_iid").Inc()
		}
		writeErr(w, status, err)
	}
	claims, err := s.awsIIDAttestor.Attest(req.RSA2048)
	if err != nil {
		// A document not shown to come from an allowed account is
		// counted, not audited: the endpoint takes no credential and any
		// AWS account can launch an instance, so anyone could otherwise
		// grow the audit chain without bound.
		if claims == nil || errors.Is(err, attest.ErrDocumentUntrusted) {
			metrics.AttestRefusalsUnaudited.WithLabelValues("aws_iid").Inc()
			writeErr(w, http.StatusUnauthorized, err)
			return
		}
		refuse(r.Context(), http.StatusUnauthorized, err, claims)
		return
	}
	idStr, err := attest.RenderAWSIIDSPIFFEID(s.awsIIDTemplate, claims)
	if err != nil {
		refuse(r.Context(), http.StatusBadRequest, err, claims)
		return
	}
	id, err := spiffeid.FromString(idStr)
	if err != nil {
		refuse(r.Context(), http.StatusBadRequest, fmt.Errorf("rendered spiffe id %q invalid: %w", idStr, err), claims)
		return
	}
	if !id.MemberOf(s.ca.TrustDomain()) {
		refuse(r.Context(), http.StatusBadRequest,
			fmt.Errorf("rendered spiffe id %q is not in trust domain %q (check --aws-iid-svid-template)", id, s.ca.TrustDomain()), claims)
		return
	}
	csr, err := parseAttestCSR(req.CSR)
	if err != nil {
		refuse(r.Context(), http.StatusBadRequest, err, claims)
		return
	}
	// The claim comes before signing so a replayed document costs no
	// issuance (AWS Private CA bills per certificate). If signing or the
	// audit record fails the claim is released. The key carries the
	// account and region as well as the instance ID, as the SVID does.
	node := claims.AccountID + "/" + claims.Region + "/" + claims.InstanceID
	gen := claims.PendingTime.UnixNano()
	claimed, prev, err := s.store.ClaimAttestedNode(r.Context(), attestedNodeKindAWSIID, node, gen)
	if err != nil {
		if errors.Is(err, storage.ErrNotLeader) {
			w.Header().Set("Retry-After", "1")
			writeErr(w, http.StatusServiceUnavailable, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if !claimed {
		refuse(r.Context(), http.StatusUnauthorized, fmt.Errorf("%w: instance %s already enrolled with a document this recent (pendingTime %s); stop and start the instance to enroll again",
			attest.ErrDocumentRejected, claims.InstanceID, claims.PendingTime.Format(time.RFC3339)), claims)
		return
	}
	// From here the claim is committed: the release and the enrollment's
	// audit record run on a context the client cannot cancel, so a
	// disconnect does not leave the document spent with no SVID out.
	finish, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	// release puts the claim back. If that fails the document stays
	// spent; the error is returned so the deny row says so.
	release := func() error {
		rerr := s.store.ReleaseAttestedNode(finish, attestedNodeKindAWSIID, node, gen, prev)
		if rerr != nil {
			slog.Error("aws iid attest: could not release the claim; the document is spent", "instance_id", claims.InstanceID, "err", rerr)
		}
		return rerr
	}
	svid, err := s.ca.IssueSVID(id, csr)
	if err != nil {
		// The CSR was already checked, so this is the CA (an upstream
		// issuer being down, say). Put the claim back so the instance can
		// retry with the same document.
		err = fmt.Errorf("issue svid: %w", err)
		if rerr := release(); rerr != nil {
			err = fmt.Errorf("%w; the document is spent (releasing the claim failed: %v), stop and start the instance to enroll again", err, rerr)
		}
		refuse(finish, http.StatusBadGateway, err, claims)
		return
	}
	// An enrollment is not handed out without its audit record.
	if err := s.appendAudit(finish, storage.AuditEvent{
		Kind:     "attest.aws_iid",
		Subject:  id.String(),
		Decision: "ok",
		Payload: mustJSON(map[string]any{
			"account_id":   claims.AccountID,
			"region":       claims.Region,
			"instance_id":  claims.InstanceID,
			"image_id":     claims.ImageID,
			"pending_time": claims.PendingTime,
			"not_after":    svid.NotAfter,
		}),
	}); err != nil {
		err = fmt.Errorf("audit: %w", err)
		if rerr := release(); rerr != nil {
			err = fmt.Errorf("%w; the document is spent (releasing the claim failed: %v), stop and start the instance to enroll again", err, rerr)
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// Counted only once the SVID goes out with its audit row.
	metrics.SVIDIssued.WithLabelValues("x509").Inc()
	writeJSON(w, http.StatusOK, AWSIIDAttestResponse{
		SPIFFEID:  id.String(),
		SVID:      string(svid.CertPEM),
		Bundle:    string(svid.BundlePEM),
		ExpiresAt: svid.NotAfter,
	})
}

// parseAttestCSR decodes and checks the PEM CSR an attestation request
// carries.
func parseAttestCSR(s string) (*x509.CertificateRequest, error) {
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
