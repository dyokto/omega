package cli

import (
	"testing"

	"github.com/dyokto/omega/internal/agent/workloadapi"
)

func TestAgentTrustDomain(t *testing.T) {
	const template = "spiffe://k8s.example/k8s/{namespace}/{serviceaccount}"
	mapped := workloadapi.Mapping{501: "spiffe://prod.example/web"}
	for _, tc := range []struct {
		name     string
		ownID    string
		mapping  workloadapi.Mapping
		k8s      bool
		template string
		want     string
	}{
		{name: "own SVID", ownID: "spiffe://own.example/agent", mapping: mapped, want: "own.example"},
		{name: "mapping", mapping: mapped, k8s: true, template: template, want: "prod.example"},
		{name: "invalid mapping skipped", mapping: workloadapi.Mapping{1: "web", 501: "spiffe://prod.example/web"}, want: "prod.example"},
		{name: "k8s template", k8s: true, template: template, want: "k8s.example"},
		{name: "template without the attestor", template: template, want: "omega.local"},
	} {
		if got := agentTrustDomain(tc.ownID, tc.mapping, tc.k8s, tc.template); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
