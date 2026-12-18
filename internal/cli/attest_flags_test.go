package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const awsIIDTestCert = "../server/attest/testdata/aws-iid-test-cert.crt"

func TestBuildAWSIIDAttestor(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		certs    []string
		accounts []string
		maxAge   time.Duration
		wantErr  string
		regions  string
	}{
		{name: "one region", certs: []string{"us-east-1=" + awsIIDTestCert}, accounts: []string{"111122223333"}, regions: "us-east-1"},
		{name: "two regions", certs: []string{"us-east-1=" + awsIIDTestCert, " eu-west-1 = " + awsIIDTestCert}, accounts: []string{"1"}, maxAge: time.Hour, regions: "eu-west-1,us-east-1"},
		{name: "no cert", accounts: []string{"1"}, wantErr: "--aws-iid-cert is required"},
		{name: "no account", certs: []string{"us-east-1=" + awsIIDTestCert}, accounts: []string{" "}, wantErr: "--aws-iid-account is required"},
		{name: "negative max age", certs: []string{"us-east-1=" + awsIIDTestCert}, accounts: []string{"1"}, maxAge: -time.Second, wantErr: "negative"},
		{name: "no region", certs: []string{awsIIDTestCert}, accounts: []string{"1"}, wantErr: "want region=path"},
		{name: "empty path", certs: []string{"us-east-1="}, accounts: []string{"1"}, wantErr: "want region=path"},
		{name: "duplicate region", certs: []string{"us-east-1=" + awsIIDTestCert, "us-east-1=" + awsIIDTestCert}, accounts: []string{"1"}, wantErr: "given twice"},
		{name: "missing file", certs: []string{"us-east-1=" + filepath.Join(dir, "nope.pem")}, accounts: []string{"1"}, wantErr: "no such file"},
		{name: "not a certificate", certs: []string{"us-east-1=" + notPEM}, accounts: []string{"1"}, wantErr: "no PEM certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := buildAWSIIDAttestor(tc.certs, tc.accounts, tc.maxAge)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(a.Regions(), ","); got != tc.regions {
				t.Fatalf("regions = %s, want %s", got, tc.regions)
			}
		})
	}
}

func TestServerCommandRequiresAWSIIDCert(t *testing.T) {
	cmd := newServerCommand()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--aws-iid-attest", "--aws-iid-account", "111122223333", "--data-dir", t.TempDir()})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--aws-iid-cert") {
		t.Fatalf("want a startup error naming --aws-iid-cert, got %v", err)
	}
}

func TestCheckAttestTemplate(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("example.org")
	cases := []struct {
		name, template, wantErr string
	}{
		{name: "ok", template: "spiffe://example.org/aws/{account_id}/{region}/{instance_id}"},
		{name: "default outside --trust-domain", template: "spiffe://omega.local/aws/{account_id}/{region}/{instance_id}", wantErr: "not in trust domain"},
		{name: "not a spiffe id", template: "https://example.org/{instance_id}", wantErr: "--aws-iid-svid-template"},
		{name: "control character", template: "spiffe://example.org/\x01{instance_id}", wantErr: "--aws-iid-svid-template"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAttestTemplate("--aws-iid-svid-template", tc.template, td, renderSampleAWSIID)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// Documents never expire, so the server bounds their age unless told
// otherwise.
func TestAWSIIDMaxAgeDefaultsToAnHour(t *testing.T) {
	f := newServerCommand().Flags().Lookup("aws-iid-max-age")
	if f == nil || f.DefValue != time.Hour.String() {
		t.Fatalf("--aws-iid-max-age default = %v, want 1h", f)
	}
}
