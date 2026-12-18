package identity_test

import (
	"errors"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/identity"
)

func TestTrustDomainOnlySource(t *testing.T) {
	src, err := identity.NewTrustDomainOnlySource("omega.local", "")
	if err != nil {
		t.Fatalf("NewTrustDomainOnlySource: %v", err)
	}
	if src.SourceKind() != identity.SourceNone {
		t.Fatalf("SourceKind() = %q, want %q", src.SourceKind(), identity.SourceNone)
	}
	if src.TrustDomain().Name() != "omega.local" {
		t.Fatalf("TrustDomain() = %q", src.TrustDomain())
	}
	if len(src.BundlePEM()) != 0 || src.IssuerURL() != "" {
		t.Fatal("a source with no identity role must serve no bundle and no issuer")
	}
	id := spiffeid.RequireFromString("spiffe://omega.local/web")
	calls := map[string]func() error{
		"IssueSVID":    func() error { _, err := src.IssueSVID(id, nil); return err },
		"IssueJWTSVID": func() error { _, err := src.IssueJWTSVID(id, []string{"a"}, 0, nil); return err },
		"IssueAccessToken": func() error {
			_, err := src.IssueAccessToken(id, []string{"a"}, 0, nil)
			return err
		},
		"JWTKeyID":                     func() error { _, err := src.JWTKeyID(); return err },
		"JWTBundle":                    func() error { _, err := src.JWTBundle(); return err },
		"ValidateJWTSVID":              func() error { _, err := src.ValidateJWTSVID("t", "a"); return err },
		"ValidatePresentedCertBinding": func() error { _, err := src.ValidatePresentedCertBinding("t", "a", nil); return err },
		"ParseJWTSVIDClaims":           func() error { _, _, err := src.ParseJWTSVIDClaims("t"); return err },
		"ParseAccessTokenClaims":       func() error { _, _, err := src.ParseAccessTokenClaims("t"); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, identity.ErrNoIdentitySource) {
			t.Errorf("%s: got %v, want ErrNoIdentitySource", name, err)
		}
	}
}

func TestTrustDomainOnlySourceKeepsItsURL(t *testing.T) {
	src, err := identity.NewTrustDomainOnlySource("omega.local", "https://pdp.example.com/")
	if err != nil {
		t.Fatalf("NewTrustDomainOnlySource: %v", err)
	}
	if got := src.IssuerURL(); got != "https://pdp.example.com" {
		t.Fatalf("IssuerURL() = %q, want the normalized URL", got)
	}
	if _, err := identity.NewTrustDomainOnlySource("omega.local", "http://pdp.example.com"); err == nil {
		t.Fatal("a plain-http public URL must be refused like --issuer-url")
	}
}

func TestTrustDomainOnlySourceRejectsBadTrustDomain(t *testing.T) {
	if _, err := identity.NewTrustDomainOnlySource("Not A Domain", ""); err == nil {
		t.Fatal("an invalid trust domain must be refused")
	}
}
