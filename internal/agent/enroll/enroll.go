// Package enroll gives the node agent its own X.509-SVID from a join
// token and keeps it current.
//
// The agent redeems the token once at POST /v1/attest/join-token and
// writes the SVID and its key to the --client-cert and --client-key
// files, which the control-plane transport already reloads when they
// change. From then on it renews the SVID through POST /v1/svid,
// authenticated by the SVID it holds, so the token is never needed
// again while the agent keeps it fresh. On restart an unexpired SVID in
// the files that chains to the control plane's bundle is used and the
// token is ignored.
package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dyokto/omega/internal/server/api"
)

// MinRemaining is how much validity an SVID found on disk must have
// left to be used instead of the join token.
const MinRemaining = time.Minute

// Load returns the leaf of the key pair in certFile and keyFile if the
// pair loads and the leaf is valid for at least MinRemaining more.
//
// A write is interrupted between the new key and the new certificate
// leaves the old certificate beside the new key; the old key is then in
// keyFile+".prev", and Load puts it back.
func Load(certFile, keyFile string, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		prev, perr := tls.LoadX509KeyPair(certFile, keyFile+prevSuffix)
		if perr != nil {
			return nil, err
		}
		if err := os.Rename(keyFile+prevSuffix, keyFile); err != nil {
			return nil, err
		}
		if err := syncDir(keyFile); err != nil {
			return nil, err
		}
		pair = prev
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, err
		}
	}
	if now.Add(MinRemaining).After(leaf.NotAfter) {
		return nil, fmt.Errorf("the SVID in %s expires at %s", certFile, leaf.NotAfter.Format(time.RFC3339))
	}
	if len(leaf.URIs) != 1 {
		return nil, fmt.Errorf("%s is not an X.509-SVID: it has %d URI SANs", certFile, len(leaf.URIs))
	}
	return leaf, nil
}

// ErrUntrusted is returned by Trusted when the SVID does not chain to
// the control plane's bundle, as opposed to the bundle not being
// fetched.
var ErrUntrusted = errors.New("the SVID does not chain to the control plane's trust bundle")

// Trusted checks that the SVID in certFile, as Load returned it, chains
// to the control plane's current X.509 bundle (GET /v1/bundle), so a
// certificate from another trust domain or an older CA is not used in
// place of the join token. client needs no client certificate.
func Trusted(ctx context.Context, client *http.Client, serverURL, certFile string, leaf *x509.Certificate) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/v1/bundle", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch the trust bundle: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch the trust bundle: control plane %d", resp.StatusCode)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(body) {
		return errors.New("the control plane's trust bundle holds no certificates")
	}
	// #nosec G304 -- operator-supplied --client-cert path.
	chainPEM, err := os.ReadFile(certFile)
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for rest := chainPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil && !c.Equal(leaf) {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("%s: %w: %w", certFile, ErrUntrusted, err)
	}
	return nil
}

// Redeem spends token at the control plane and writes the SVID it is
// redeemed for to certFile and keyFile. client must not need the SVID
// it is about to get: plain TLS, verified against the server's CA.
func Redeem(ctx context.Context, client *http.Client, serverURL, token, certFile, keyFile string) (*x509.Certificate, error) {
	return request(ctx, client, serverURL+"/v1/attest/join-token", func(csr string) any {
		return api.JoinTokenAttestRequest{Token: token, CSR: csr}
	}, certFile, keyFile)
}

// Renew asks for a fresh SVID for spiffeID through POST /v1/svid and
// writes it over certFile and keyFile. client presents the current SVID.
func Renew(ctx context.Context, client *http.Client, serverURL, spiffeID, certFile, keyFile string) (*x509.Certificate, error) {
	return request(ctx, client, serverURL+"/v1/svid", func(csr string) any {
		return api.IssueSVIDRequest{SPIFFEID: spiffeID, CSR: csr}
	}, certFile, keyFile)
}

func request(ctx context.Context, client *http.Client, url string, body func(csr string) any, certFile, keyFile string) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control plane %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	// Both issuance responses carry the SVID in "svid".
	var issued struct {
		SVID string `json:"svid"`
	}
	if err := json.Unmarshal(out, &issued); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	block, _ := pem.Decode([]byte(issued.SVID))
	if block == nil {
		return nil, errors.New("the control plane returned no PEM SVID")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SVID: %w", err)
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the returned SVID is not for the key the agent sent")
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	// The key first: until the certificate follows, the pair does not
	// match and the transport keeps serving the one it last loaded. The
	// old key is kept beside it until then, so a crash in between leaves
	// a pair Load can restore.
	// #nosec G304 -- operator-supplied --client-key path.
	if old, err := os.ReadFile(keyFile); err == nil {
		if err := writeFile(keyFile+prevSuffix, old); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := writeFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, err
	}
	if err := writeFile(certFile, []byte(issued.SVID)); err != nil {
		return nil, err
	}
	if err := os.Remove(keyFile + prevSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return leaf, nil
}

// prevSuffix names the key kept while a new pair is being written.
const prevSuffix = ".prev"

// syncDir makes a rename in path's directory durable.
func syncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// writeFile replaces path atomically, readable by the owner only.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(path)
}

// RenewAt is when an SVID is renewed: halfway through its validity, as
// the agent renews workload SVIDs.
func RenewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
}

// Keep renews leaf before it expires, for as long as ctx lives. A failed
// renewal is retried every retry until it succeeds; once the SVID has
// expired the control plane no longer accepts it, and the agent needs a
// new join token.
func Keep(ctx context.Context, client *http.Client, serverURL string, leaf *x509.Certificate, certFile, keyFile string, retry time.Duration) {
	id := leaf.URIs[0].String()
	next := RenewAt(leaf)
	for {
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		renewed, err := Renew(ctx, client, serverURL, id, certFile, keyFile)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Error("enroll: renewing the agent SVID failed", "spiffe_id", id, "expires", leaf.NotAfter, "err", err)
			next = time.Now().Add(retry)
			continue
		}
		leaf = renewed
		next = RenewAt(leaf)
		slog.Info("enroll: renewed the agent SVID", "spiffe_id", id, "expires", leaf.NotAfter)
	}
}
