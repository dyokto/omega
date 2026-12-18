package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/attest"
)

// buildAWSIIDAttestor turns the --aws-iid-* flags into an attestor.
// certSpecs are repeated `region=path` values, each naming the PEM file
// of AWS's RSA-2048 certificate for that region.
func buildAWSIIDAttestor(certSpecs, accounts []string, maxAge time.Duration) (*attest.AWSIIDAttestor, error) {
	if len(certSpecs) == 0 {
		return nil, errors.New("--aws-iid-cert is required (region=path to AWS's RSA-2048 certificate for that region)")
	}
	if !hasNonEmpty(accounts) {
		return nil, errors.New("--aws-iid-account is required (the AWS account IDs whose instances may enroll)")
	}
	if maxAge < 0 {
		return nil, errors.New("--aws-iid-max-age must not be negative")
	}
	certs := make(map[string]*x509.Certificate, len(certSpecs))
	for _, spec := range certSpecs {
		region, path, ok := strings.Cut(spec, "=")
		region, path = strings.TrimSpace(region), strings.TrimSpace(path)
		if !ok || region == "" || path == "" {
			return nil, fmt.Errorf("--aws-iid-cert %q: want region=path", spec)
		}
		if _, dup := certs[region]; dup {
			return nil, fmt.Errorf("--aws-iid-cert: region %s given twice", region)
		}
		// #nosec G304 -- operator-supplied --aws-iid-cert path.
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("--aws-iid-cert %s: %w", region, err)
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("--aws-iid-cert %s: %s holds no PEM certificate", region, path)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("--aws-iid-cert %s: %w", region, err)
		}
		certs[region] = cert
	}
	var accts []string
	for _, a := range accounts {
		if a = strings.TrimSpace(a); a != "" {
			accts = append(accts, a)
		}
	}
	return attest.NewAWSIIDAttestor(attest.AWSIIDConfig{Certificates: certs, Accounts: accts, MaxAge: maxAge})
}

// checkAttestTemplate renders template with sample values (render) and
// refuses it at startup when the result is not a SPIFFE ID in td, which
// would otherwise fail every enrollment with a 400.
func checkAttestTemplate(flag, template string, td spiffeid.TrustDomain, render func(string) (string, error)) error {
	out, err := render(template)
	if err != nil {
		return fmt.Errorf("%s: %w", flag, err)
	}
	id, err := spiffeid.FromString(out)
	if err != nil {
		return fmt.Errorf("%s %q: %w", flag, template, err)
	}
	if !id.MemberOf(td) {
		return fmt.Errorf("%s %q is not in trust domain %q", flag, template, td)
	}
	return nil
}

func renderSampleAWSIID(template string) (string, error) {
	return attest.RenderAWSIIDSPIFFEID(template, &attest.AWSIIDClaims{AccountID: "111122223333", Region: "us-east-1", InstanceID: "i-0123456789abcdef0"})
}
