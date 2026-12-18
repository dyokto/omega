package attest

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
)

// ErrDocumentRejected is wrapped into every error that represents a
// failed check on an EC2 instance identity document: bad encoding, a
// signature that does not verify against the region's certificate, an
// account or region not on the allowlist, or a document too old. The
// HTTP layer answers these with 401 and audits the ones that are not
// ErrDocumentUntrusted as a deny.
var ErrDocumentRejected = errors.New("aws iid attest: document rejected")

// ErrDocumentUntrusted wraps ErrDocumentRejected for a document refused
// before it was shown to come from an allowed account: unparseable,
// oversized, from an unknown region, with a bad signature, or from an
// account not on the allowlist. Anyone can send one (any AWS account
// can launch an instance), so the HTTP layer counts these in a metric
// instead of writing an audit row.
var ErrDocumentUntrusted = fmt.Errorf("%w: not from an allowed account", ErrDocumentRejected)

// maxRSA2048Len bounds the signature omega will parse. IMDS returns
// about 1.5 KiB; the PKCS #7 parser accepts BER, whose nested
// indefinite lengths cost time and memory quadratic in the input, so
// anything much larger is refused before it is decoded.
const maxRSA2048Len = 8 << 10

// maxErrValueLen bounds how much of an unverified value is quoted in an
// error, since the error goes back to the caller and into the logs.
const maxErrValueLen = 64

// clip shortens an unverified value for an error message.
func clip(s string) string {
	if len(s) <= maxErrValueLen {
		return s
	}
	return s[:maxErrValueLen] + "..."
}

// AWSIIDConfig configures an AWSIIDAttestor.
type AWSIIDConfig struct {
	// Certificates maps a region to the AWS RSA-2048 public certificate
	// for instance identity document signatures in that region, as AWS
	// publishes it. A document from a region with no certificate here
	// is refused, so the map is also the region allowlist.
	Certificates map[string]*x509.Certificate
	// Accounts is the allowlist of AWS account IDs. Required.
	Accounts []string
	// MaxAge, when positive, refuses a document whose pendingTime (when
	// the instance was last launched or started) is older than this.
	MaxAge time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// AWSIIDClaims are the fields of a verified instance identity document
// that omega uses.
type AWSIIDClaims struct {
	AccountID        string    `json:"accountId"`
	Region           string    `json:"region"`
	InstanceID       string    `json:"instanceId"`
	ImageID          string    `json:"imageId"`
	InstanceType     string    `json:"instanceType"`
	AvailabilityZone string    `json:"availabilityZone"`
	PendingTime      time.Time `json:"pendingTime"`
}

// AWSIIDAttestor verifies EC2 instance identity documents signed with
// the RSA-2048 PKCS #7 signature
// (`/latest/dynamic/instance-identity/rsa2048` in IMDS). It never calls
// AWS: the regional certificates are configured up front.
type AWSIIDAttestor struct {
	certs    map[string]*x509.Certificate
	accounts []string
	maxAge   time.Duration
	now      func() time.Time
}

// NewAWSIIDAttestor validates cfg and returns an attestor.
func NewAWSIIDAttestor(cfg AWSIIDConfig) (*AWSIIDAttestor, error) {
	if len(cfg.Certificates) == 0 {
		return nil, errors.New("aws iid attest: at least one region certificate is required")
	}
	if len(cfg.Accounts) == 0 {
		return nil, errors.New("aws iid attest: at least one account is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	certs := make(map[string]*x509.Certificate, len(cfg.Certificates))
	for region, c := range cfg.Certificates {
		if region == "" || c == nil {
			return nil, errors.New("aws iid attest: empty region or nil certificate")
		}
		pub, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("aws iid attest: region %s: certificate key is %T, want RSA (use the RSA-2048 certificate)", region, c.PublicKey)
		}
		if pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("aws iid attest: region %s: certificate key is RSA-%d, want RSA-2048 (use the RSA-2048 certificate)", region, pub.N.BitLen())
		}
		// pkcs7's Verify does not look at the signer's validity, so an
		// expired certificate would keep working unnoticed.
		if !c.NotAfter.IsZero() && now().After(c.NotAfter) {
			return nil, fmt.Errorf("aws iid attest: region %s: certificate expired at %s; get the current one from AWS", region, c.NotAfter.Format(time.RFC3339))
		}
		certs[region] = c
	}
	for _, a := range cfg.Accounts {
		if strings.TrimSpace(a) == "" {
			return nil, errors.New("aws iid attest: account values must be non-empty")
		}
	}
	return &AWSIIDAttestor{
		certs:    certs,
		accounts: slices.Clone(cfg.Accounts),
		maxAge:   cfg.MaxAge,
		now:      now,
	}, nil
}

// Regions returns the configured regions in sorted order.
func (a *AWSIIDAttestor) Regions() []string {
	out := make([]string, 0, len(a.certs))
	for r := range a.certs {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

// Attest verifies the RSA-2048 PKCS #7 signature rsa2048 (base64 as IMDS
// returns it, with or without the PEM armor) and returns the document it
// carries. The signer must be the configured certificate for the region
// the document names, with RSA and SHA-256; the account must be on the
// allowlist; pendingTime must not be in the future nor, with MaxAge set,
// older than MaxAge.
//
// A rejected document from an allowed account comes back with its
// claims as well as the error, so the caller can name the instance in
// the audit row; any other error comes with nil claims.
//
// Attest does not stop a document from being presented twice; the
// caller records the instance and pendingTime (ClaimAttestedNode) so
// each document enrolls once.
func (a *AWSIIDAttestor) Attest(rsa2048 string) (*AWSIIDClaims, error) {
	if a == nil {
		return nil, errors.New("aws iid attest: attestor is nil (not configured)")
	}
	if len(rsa2048) > maxRSA2048Len {
		return nil, fmt.Errorf("%w: signature is %d bytes, more than %d", ErrDocumentUntrusted, len(rsa2048), maxRSA2048Len)
	}
	der, err := decodePKCS7(rsa2048)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDocumentUntrusted, err)
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse pkcs7: %v", ErrDocumentUntrusted, err)
	}
	if len(p7.Content) == 0 {
		return nil, fmt.Errorf("%w: pkcs7 carries no document", ErrDocumentUntrusted)
	}
	if len(p7.Signers) != 1 {
		return nil, fmt.Errorf("%w: pkcs7 has %d signers, want 1", ErrDocumentUntrusted, len(p7.Signers))
	}
	signer := p7.Signers[0]
	if !signer.DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) {
		return nil, fmt.Errorf("%w: digest algorithm %s, want SHA-256", ErrDocumentUntrusted, clip(signer.DigestAlgorithm.Algorithm.String()))
	}
	if enc := signer.DigestEncryptionAlgorithm.Algorithm; !enc.Equal(pkcs7.OIDEncryptionAlgorithmRSA) && !enc.Equal(pkcs7.OIDEncryptionAlgorithmRSASHA256) {
		return nil, fmt.Errorf("%w: signature algorithm %s, want RSA", ErrDocumentUntrusted, clip(enc.String()))
	}

	// The region is read before the signature is checked only to pick
	// the certificate; nothing else is trusted until Verify passes.
	var unverified struct {
		Region string `json:"region"`
	}
	if err := json.Unmarshal(p7.Content, &unverified); err != nil {
		return nil, fmt.Errorf("%w: document is not JSON: %v", ErrDocumentUntrusted, err)
	}
	cert, ok := a.certs[unverified.Region]
	if !ok {
		return nil, fmt.Errorf("%w: region %q is not configured", ErrDocumentUntrusted, clip(unverified.Region))
	}
	// Only the configured certificate may sign: any certificates the
	// message carries are discarded.
	p7.Certificates = []*x509.Certificate{cert}
	if err := p7.Verify(); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrDocumentUntrusted, err)
	}
	var c AWSIIDClaims
	if err := json.Unmarshal(p7.Content, &c); err != nil {
		return nil, fmt.Errorf("%w: decode document: %v", ErrDocumentUntrusted, err)
	}
	if !slices.Contains(a.accounts, c.AccountID) {
		return nil, fmt.Errorf("%w: account %q is not allowed", ErrDocumentUntrusted, clip(c.AccountID))
	}
	// From here the document is from an allowed account, and the claims
	// go back with the error for the audit row.
	now := a.now()
	// pkcs7's Verify does not look at the signer's validity. The startup
	// check alone would let a long-running server go on trusting a
	// certificate past its NotAfter.
	if now.Before(cert.NotBefore) || (!cert.NotAfter.IsZero() && now.After(cert.NotAfter)) {
		return &c, fmt.Errorf("%w: the certificate for region %s is valid from %s to %s; get the current one from AWS",
			ErrDocumentRejected, c.Region, cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	if c.InstanceID == "" || c.PendingTime.IsZero() {
		return &c, fmt.Errorf("%w: document lacks instanceId or pendingTime", ErrDocumentRejected)
	}
	if c.PendingTime.After(now.Add(time.Minute)) {
		return &c, fmt.Errorf("%w: pendingTime %s is in the future", ErrDocumentRejected, c.PendingTime.Format(time.RFC3339))
	}
	if a.maxAge > 0 && now.Sub(c.PendingTime) > a.maxAge {
		return &c, fmt.Errorf("%w: pendingTime %s is older than %s", ErrDocumentRejected, c.PendingTime.Format(time.RFC3339), a.maxAge)
	}
	return &c, nil
}

// decodePKCS7 accepts the base64 body IMDS returns, with or without the
// `-----BEGIN PKCS7-----` armor AWS's verification steps add.
func decodePKCS7(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("signature is empty")
	}
	if strings.HasPrefix(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil || block.Type != "PKCS7" {
			return nil, errors.New("signature: invalid PEM, want a PKCS7 block")
		}
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, fmt.Errorf("signature: base64: %v", err)
	}
	return der, nil
}

// RenderAWSIIDSPIFFEID interpolates `{account_id}`, `{region}` and
// `{instance_id}` in template from a verified document.
func RenderAWSIIDSPIFFEID(template string, c *AWSIIDClaims) (string, error) {
	if c == nil {
		return "", errors.New("aws iid attest: claims are nil")
	}
	vals := []struct{ placeholder, value string }{
		{"{account_id}", c.AccountID},
		{"{region}", c.Region},
		{"{instance_id}", c.InstanceID},
	}
	return renderTemplate("aws iid attest", template, vals)
}

// renderTemplate substitutes each placeholder in one pass. A value used
// by the template must be non-empty and a single SPIFFE path segment,
// so a document field cannot add path structure to the ID.
func renderTemplate(prefix, template string, vals []struct{ placeholder, value string }) (string, error) {
	pairs := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		pairs = append(pairs, v.placeholder, v.value)
		if !strings.Contains(template, v.placeholder) {
			continue
		}
		if v.value == "" {
			return "", fmt.Errorf("%s: template uses %s but the value is empty", prefix, v.placeholder)
		}
		if strings.ContainsAny(v.value, "/") {
			return "", fmt.Errorf("%s: value for %s contains '/'", prefix, v.placeholder)
		}
		for _, r := range v.value {
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("%s: value for %s contains a control character", prefix, v.placeholder)
			}
		}
	}
	return strings.NewReplacer(pairs...).Replace(template), nil
}
