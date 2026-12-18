package cli

import (
	"os"
	"strings"
	"testing"
)

func TestParseIDJAGIDPFlags(t *testing.T) {
	const iss = "https://omega.example.com"
	cfgs, err := parseIDJAGIDPFlags([]string{"name=corp,issuer=https://idp.example.com,template=spiffe://td/humans/{sub}"}, iss)
	if err != nil {
		t.Fatalf("valid flag: %v", err)
	}
	c := cfgs[0]
	if len(c.Audiences) != 1 || c.Audiences[0] != iss || c.RequiredTyp != "oauth-id-jag+jwt" || !c.ExactAudience {
		t.Errorf("config: %+v", c)
	}

	if len(c.DefaultResources) != 0 {
		t.Errorf("default resources without resource=: %v", c.DefaultResources)
	}
	cfgs, err = parseIDJAGIDPFlags([]string{"name=kc,issuer=https://kc.example.com/realms/corp,template=spiffe://td/humans/{sub},resource=mcp://github,resource=https://mcp.example.com/slack,resource=mcp://github"}, iss)
	if err != nil {
		t.Fatalf("resource=: %v", err)
	}
	if got := cfgs[0].DefaultResources; len(got) != 2 || got[0] != "mcp://github" || got[1] != "https://mcp.example.com/slack" {
		t.Errorf("default resources = %v", got)
	}

	cases := []struct {
		name  string
		specs []string
		want  string
	}{
		{"relative resource", []string{"name=a,issuer=https://a,template=spiffe://td/{sub},resource=github"}, "absolute URI"},
		{"resource with fragment", []string{"name=a,issuer=https://a,template=spiffe://td/{sub},resource=https://t/x#y"}, "absolute URI"},
		{"unknown key", []string{"name=a,issuer=https://a,template=spiffe://td/{sub},audience=x"}, "unknown key"},
		{"not key=value", []string{"name=a,issuer"}, "key=value"},
		{"duplicate issuer", []string{
			"name=a,issuer=https://a,template=spiffe://td/{idp}/{sub}",
			"name=b,issuer=https://a,template=spiffe://td/{idp}/{sub}",
		}, "more than once"},
		{"two idps without {idp}", []string{
			"name=a,issuer=https://a,template=spiffe://td/{sub}",
			"name=b,issuer=https://b,template=spiffe://td/{idp}/{sub}",
		}, "{idp}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseIDJAGIDPFlags(tc.specs, iss)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestParseIDJAGClientFlags(t *testing.T) {
	dir := t.TempDir()
	jwks := dir + "/jwks.json"
	// An EC P-256 public key; the exact point does not matter here.
	src := `{"keys":[{"kty":"EC","crv":"P-256","kid":"ema-1","use":"sig","alg":"ES256",` +
		`"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",` +
		`"y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`
	if err := os.WriteFile(jwks, []byte(src), 0o644); err != nil {
		t.Fatalf("write jwks: %v", err)
	}
	spec := "client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=" + jwks
	clients, err := parseIDJAGClientFlags([]string{spec})
	if err != nil {
		t.Fatalf("valid flag: %v", err)
	}
	if c, err := parseIDJAGClientFlags([]string{spec + ",idp=corp"}); err != nil || c[0].IDP != "corp" {
		t.Errorf("idp key: %+v %v", c, err)
	}
	if len(clients) != 1 || clients[0].ClientID != "ema-app" ||
		clients[0].SPIFFEID.String() != "spiffe://omega.local/agents/ema-app" {
		t.Errorf("clients: %+v", clients)
	}

	cases := []struct {
		name  string
		specs []string
		want  string
	}{
		{"unknown key", []string{spec + ",secret=x"}, "unknown key"},
		{"repeated key", []string{spec + ",client_id=other-app"}, "repeated"},
		{"pipe in client_id", []string{"client_id=a|b,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=" + jwks}, "must not contain '|'"},
		{"no jwks_file", []string{"client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app"}, "jwks_file is required"},
		{"missing jwks file", []string{"client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=" + dir + "/nope.json"}, "read jwks_file"},
		{"duplicate client_id", []string{spec, spec}, "more than once"},
		{"shared key", []string{spec,
			"client_id=other-app,spiffe_id=spiffe://omega.local/agents/other-app,jwks_file=" + jwks}, "share a key"},
		{"duplicate spiffe_id", []string{spec,
			"client_id=other-app,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=" + jwks}, "more than one client_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseIDJAGClientFlags(tc.specs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
