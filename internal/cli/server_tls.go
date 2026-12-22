package cli

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

// serverTLS is the listener's TLS material. The keypair and --client-ca
// are files, re-read on SIGHUP. --client-ca decides which CAs the listener
// trusts. When it lists a CA that is or was in the server's own trust
// bundle, the operator trusts Omega's issuer, and the client CAs also
// follow that bundle as it is at each handshake: SVIDs from a CA prepared
// or activated with `omega ca` (ADR 0019) are accepted without a restart,
// and a retired CA stays trusted only while --client-ca lists it. A CA
// above another one in the bundle is not taken from it: trusting an
// organization's root would admit every CA under that root. When the
// file lists none of Omega's CAs, the client CAs are the file alone.
type serverTLS struct {
	certFile, keyFile, clientCAFile string
	clientAuth                      tls.ClientAuthType
	bundle                          func() []byte

	mu        sync.Mutex
	cert      tls.Certificate
	fileCAs   []*x509.Certificate
	ownCAs    map[string]bool // every CA seen in the trust bundle, by DER
	pool      *x509.CertPool
	poolFrom  []byte // the bundle pool was built from
	poolStale bool   // fileCAs changed since pool was built
	// fetches numbers each read of the bundle in the order it started, and
	// poolGen is the number of the read poolFrom came from. A read that
	// started earlier never replaces a later one.
	fetches atomic.Uint64
	poolGen uint64
}

// buildServerTLS reads the TLS flags. It returns (nil, nil) when no
// --tls-cert/--tls-key are set so the caller serves plaintext HTTP (the
// backward-compatible default).
//
// When cert+key are set it serves TLS with a 1.2 floor. When --client-ca
// is additionally set it switches to mutual TLS: client certificates are
// verified against the client CAs, which is what lets the application
// layer trust the SPIFFE URI SAN it reads off the peer cert. They are
// required on every handshake unless clientCertOptional, in which case
// only a presented certificate is checked. bundle returns the server's
// trust bundle (PEM).
func buildServerTLS(certFile, keyFile, clientCAFile string, clientCertOptional bool, bundle func() []byte) (*serverTLS, error) {
	if clientCertOptional && clientCAFile == "" {
		return nil, errors.New("--client-cert-optional requires --client-ca")
	}
	if certFile == "" && keyFile == "" {
		if clientCAFile != "" {
			return nil, errors.New("--client-ca requires --tls-cert/--tls-key: client-cert verification only applies to a TLS listener")
		}
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("--tls-cert and --tls-key must be set together")
	}
	s := &serverTLS{certFile: certFile, keyFile: keyFile, clientCAFile: clientCAFile, bundle: bundle}
	if clientCAFile != "" {
		s.clientAuth = tls.RequireAndVerifyClientCert
		if clientCertOptional {
			// Routes that need a caller identity still demand a verified
			// SVID through requireSPIFFEAuth; only the handshake stops
			// insisting on one.
			s.clientAuth = tls.VerifyClientCertIfGiven
		}
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	// Record the bundle's CAs now, so a CA retired before the first
	// handshake still counts as Omega's.
	s.current()
	return s, nil
}

// reload re-reads the keypair and --client-ca. On any error the material
// in use stays.
func (s *serverTLS) reload() error {
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load tls keypair: %w", err)
	}
	var fileCAs []*x509.Certificate
	if s.clientCAFile != "" {
		// #nosec G304 -- clientCAFile is operator-supplied via --client-ca, not user input.
		data, err := os.ReadFile(s.clientCAFile)
		if err != nil {
			return fmt.Errorf("read --client-ca: %w", err)
		}
		fileCAs = parsePEMCerts(data)
		if len(fileCAs) == 0 {
			return fmt.Errorf("--client-ca %q contained no PEM certificates", s.clientCAFile)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cert, s.fileCAs, s.poolStale = cert, fileCAs, true
	return nil
}

// config is the listener's tls.Config. Each handshake gets the keypair
// and client CAs current at that moment.
func (s *serverTLS) config() *tls.Config {
	// GetConfigForClient replaces the whole config, so the ALPN list
	// http.Server would add to the base one has to be in both.
	protos := []string{"h2", "http/1.1"}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protos,
		ClientAuth: s.clientAuth,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			// A copy: reload replaces s.cert while a handshake may still
			// be reading the one returned here.
			c := s.cert
			return &c, nil
		},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cert, pool := s.current()
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				NextProtos:   protos,
				Certificates: []tls.Certificate{cert},
				ClientAuth:   s.clientAuth,
				ClientCAs:    pool,
			}, nil
		},
	}
}

// current returns the keypair and the client CA pool, rebuilding the pool
// when --client-ca was re-read or the trust bundle changed.
func (s *serverTLS) current() (tls.Certificate, *x509.CertPool) {
	if s.clientAuth == tls.NoClientCert {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.cert, nil
	}
	// Outside the lock: with an external CA backend the bundle can come
	// from the issuer when its cache has expired.
	gen := s.fetches.Add(1)
	var bundle []byte
	if s.bundle != nil {
		bundle = s.bundle()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen > s.poolGen {
		if !bytes.Equal(bundle, s.poolFrom) {
			s.poolFrom, s.poolStale = bytes.Clone(bundle), true
		}
		s.poolGen = gen
	}
	if s.pool == nil || s.poolStale {
		own := parsePEMCerts(s.poolFrom)
		if s.ownCAs == nil {
			s.ownCAs = make(map[string]bool)
		}
		for _, c := range own {
			s.ownCAs[string(c.Raw)] = true
		}
		pool := x509.NewCertPool()
		followBundle := false
		for _, c := range s.fileCAs {
			pool.AddCert(c)
			followBundle = followBundle || s.ownCAs[string(c.Raw)]
		}
		if followBundle {
			for _, c := range own {
				if !issuedAnother(c, own) {
					pool.AddCert(c)
				}
			}
		}
		s.pool, s.poolStale = pool, false
	}
	return s.cert, s.pool
}

// issuedAnother reports whether c issued another CA in cas. A CA renewed
// with the same name and key is the same CA, not one c issued.
func issuedAnother(c *x509.Certificate, cas []*x509.Certificate) bool {
	for _, o := range cas {
		if bytes.Equal(o.RawSubject, c.RawSubject) && bytes.Equal(o.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo) {
			continue
		}
		if bytes.Equal(o.RawIssuer, c.RawSubject) && o.CheckSignatureFrom(c) == nil {
			return true
		}
	}
	return false
}

// parsePEMCerts returns the certificates in data. Like
// x509.CertPool.AppendCertsFromPEM, it skips blocks that are not a
// certificate or do not parse.
func parsePEMCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}
