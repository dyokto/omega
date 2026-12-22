package identity

import (
	"testing"
	"time"
)

// While one caller refreshes an expired bundle, the others get the cached
// one: the TLS listener reads the bundle on every handshake, so queueing
// behind an issuer that hangs would fail them.
func TestBundlePEMServesTheCacheDuringARefresh(t *testing.T) {
	vault, step := &vaultPKIAuthority{}, &stepCAAuthority{}
	gcp, aws := &gcpCASAuthority{}, &awsPCAAuthority{}
	vault.bundle, step.bundle, gcp.bundle, aws.bundle = []byte("cached"), []byte("cached"), []byte("cached"), []byte("cached")
	vault.refreshMu.Lock()
	step.refreshMu.Lock()
	gcp.refreshMu.Lock()
	aws.refreshMu.Lock()
	for name, bundlePEM := range map[string]func() []byte{
		"vault-pki": vault.BundlePEM, "step-ca": step.BundlePEM, "gcp-cas": gcp.BundlePEM, "aws-pca": aws.BundlePEM,
	} {
		t.Run(name, func(t *testing.T) {
			got := make(chan []byte, 1)
			go func() { got <- bundlePEM() }()
			select {
			case b := <-got:
				if string(b) != "cached" {
					t.Fatalf("bundle = %q", b)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("BundlePEM waited for the refresh in progress")
			}
		})
	}
}
