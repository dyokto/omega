package cli

import (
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
