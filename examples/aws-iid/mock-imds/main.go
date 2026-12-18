// mock-imds is a stand-in for the EC2 instance metadata service for the
// examples/aws-iid demo. It holds an RSA-2048 key and a self-signed
// certificate playing AWS's regional RSA-2048 certificate, writes that
// certificate to --cert-out, and serves the instance identity document
// and its RSA-2048 PKCS #7 signature at the IMDS paths:
//
//	GET /latest/dynamic/instance-identity/document
//	GET /latest/dynamic/instance-identity/rsa2048
//
// POST /stop-start moves pendingTime forward, as stopping and starting
// a real instance does, so the next document is a new one.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/smallstep/pkcs7"
)

type imds struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate

	mu      sync.Mutex
	doc     map[string]any
	pending time.Time
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18490", "listen address")
	certOut := flag.String("cert-out", "region-cert.pem", "where to write the region certificate")
	account := flag.String("account", "111122223333", "accountId in the document")
	region := flag.String("region", "us-east-1", "region in the document")
	instance := flag.String("instance", "i-0demo0000000000001", "instanceId in the document")
	flag.Parse()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Country: []string{"US"}, Organization: []string{"Mock IMDS region certificate"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*certOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		log.Fatal(err)
	}
	m := &imds{key: key, cert: cert, pending: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), doc: map[string]any{
		"accountId":        *account,
		"architecture":     "x86_64",
		"availabilityZone": *region + "a",
		"imageId":          "ami-0demo000000000001",
		"instanceId":       *instance,
		"instanceType":     "t3.micro",
		"privateIp":        "10.0.0.10",
		"region":           *region,
		"version":          "2017-09-30",
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /latest/dynamic/instance-identity/document", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(m.document())
	})
	mux.HandleFunc("GET /latest/dynamic/instance-identity/rsa2048", func(w http.ResponseWriter, _ *http.Request) {
		sd, err := pkcs7.NewSignedData(m.document())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if err := sd.AddSigner(m.cert, m.key, pkcs7.SignerInfoConfig{}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out, err := sd.Finish()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(out)))
	})
	mux.HandleFunc("POST /stop-start", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.pending = m.pending.Add(time.Second)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	log.Printf("mock-imds listening on %s", *addr)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func (m *imds) document() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.doc["pendingTime"] = m.pending.Format(time.RFC3339)
	b, _ := json.MarshalIndent(m.doc, "", "  ")
	return b
}
