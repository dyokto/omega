// mock-entra stands in for both sides of Azure managed identity for the
// examples/azure-msi demo:
//
//   - Microsoft Entra ID: tenant-specific v1.0 and v2.0 OpenID Connect
//     metadata and the JWKS they name, which omega reads;
//   - the instance metadata service token endpoint a VM calls,
//     GET /metadata/identity/oauth2/token?resource=...&api-version=...
//     with `Metadata: true`, which returns a v1.0 access token for the
//     requested resource, signed with the key in the JWKS.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18590", "listen address")
	tenant := flag.String("tenant", "00000000-0000-4000-8000-0000000000aa", "tenant ID")
	objectID := flag.String("object-id", "00000000-0000-4000-8000-0000000000bb", "managed identity object ID")
	mirid := flag.String("mirid", "/subscriptions/00000000-0000-4000-8000-0000000000cc/resourcegroups/rg-demo/providers/Microsoft.ManagedIdentity/userAssignedIdentities/web-id", "xms_mirid claim")
	flag.Parse()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	const kid = "mock-key-1"
	base := "http://" + *addr
	v1Issuer := "https://sts.windows.net/" + *tenant + "/"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /{tenant}/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"issuer": "https://sts.windows.net/" + r.PathValue("tenant") + "/", "jwks_uri": base + "/common/discovery/keys"})
	})
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"issuer": base + "/" + r.PathValue("tenant") + "/v2.0", "jwks_uri": base + "/" + r.PathValue("tenant") + "/discovery/v2.0/keys"})
	})
	jwks := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"}}})
	}
	mux.HandleFunc("GET /common/discovery/keys", jwks)
	mux.HandleFunc("GET /{tenant}/discovery/v2.0/keys", jwks)
	mux.HandleFunc("GET /metadata/identity/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			http.Error(w, "Metadata header required", http.StatusBadRequest)
			return
		}
		resource := r.URL.Query().Get("resource")
		if resource == "" {
			http.Error(w, "resource required", http.StatusBadRequest)
			return
		}
		now := time.Now()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		exp := now.Add(time.Hour)
		tok, err := jwt.Signed(signer).Claims(map[string]any{
			"aud": resource, "iss": v1Issuer, "iat": now.Unix(), "nbf": now.Unix(), "exp": exp.Unix(),
			"tid": *tenant, "oid": *objectID, "sub": *objectID, "idtyp": "app", "ver": "1.0",
			"appid": "00000000-0000-4000-8000-0000000000dd", "xms_mirid": *mirid,
		}).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{
			"access_token": tok, "token_type": "Bearer", "resource": resource,
			"expires_on": strconv.FormatInt(exp.Unix(), 10),
		})
	})
	log.Printf("mock-entra listening on %s", *addr)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
