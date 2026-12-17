package identity

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// SourceNone means this process has no identity source at all: it is
// `omega server policy`, which decides and audits but neither issues
// SVIDs nor holds trust material. Callers authenticate to it over mTLS
// against --client-ca, so it never needs a bundle of its own.
const SourceNone SourceKind = "none"

// ErrNoIdentitySource is returned by every issuing, signing and
// validating method of the Source behind `omega server policy`.
var ErrNoIdentitySource = errors.New("identity: this server runs the policy role only and has no identity source; issue and validate SVIDs with `omega server identity`")

// noSource knows its trust domain and public URL and nothing else. The
// trust domain is what the policy role still needs to place a SPIFFE ID
// in a domain; the URL names the PDP in AuthZEN discovery.
type noSource struct {
	td  spiffeid.TrustDomain
	url string
}

// NewTrustDomainOnlySource returns the Source for a server that runs the
// policy role alone. Every method that would issue, sign or validate a
// token fails with ErrNoIdentitySource, and the bundles are empty.
// publicURL may be empty, which leaves AuthZEN discovery off.
func NewTrustDomainOnlySource(trustDomain, publicURL string) (Source, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return nil, fmt.Errorf("identity: trust domain: %w", err)
	}
	u, err := normalizeIssuerURL(publicURL)
	if err != nil {
		return nil, err
	}
	return noSource{td: td, url: u}, nil
}

func (noSource) SourceKind() SourceKind              { return SourceNone }
func (n noSource) TrustDomain() spiffeid.TrustDomain { return n.td }
func (noSource) BundlePEM() []byte                   { return nil }
func (n noSource) IssuerURL() string                 { return n.url }
func (noSource) JWTKeyID() (string, error)           { return "", ErrNoIdentitySource }
func (noSource) JWTBundle() ([]byte, error)          { return nil, ErrNoIdentitySource }

func (noSource) IssueSVID(spiffeid.ID, *x509.CertificateRequest) (*SVID, error) {
	return nil, ErrNoIdentitySource
}

func (noSource) IssueJWTSVID(spiffeid.ID, []string, time.Duration, map[string]any) (*JWTSVID, error) {
	return nil, ErrNoIdentitySource
}

func (noSource) IssueAccessToken(spiffeid.ID, []string, time.Duration, map[string]any) (*JWTSVID, error) {
	return nil, ErrNoIdentitySource
}

func (noSource) ValidateJWTSVID(string, string) (spiffeid.ID, error) {
	return spiffeid.ID{}, ErrNoIdentitySource
}

func (noSource) ValidatePresentedCertBinding(string, string, *x509.Certificate) (spiffeid.ID, error) {
	return spiffeid.ID{}, ErrNoIdentitySource
}

func (noSource) ParseJWTSVIDClaims(string) (spiffeid.ID, map[string]any, error) {
	return spiffeid.ID{}, nil, ErrNoIdentitySource
}

func (noSource) ParseAccessTokenClaims(string) (spiffeid.ID, map[string]any, error) {
	return spiffeid.ID{}, nil, ErrNoIdentitySource
}
