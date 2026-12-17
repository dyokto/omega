package policy_test

import (
	"slices"
	"testing"

	"github.com/dyokto/omega/internal/server/policy"
)

func TestDirectoryReferences(t *testing.T) {
	sources := map[string]string{
		"domain.cedar":  `forbid(principal in Domain::"media", action == Action::"token.exchange", resource);`,
		"group.cedar":   `permit(principal in Group :: "media:oncall", action, resource);`,
		"spaced.cedar":  "forbid(principal,action,resource) when { principal in Domain\n::\"x\" };",
		"spiffe.cedar":  `permit(principal == Spiffe::"spiffe://omega.local/Domain::x", action, resource);`,
		"comment.cedar": "// a Group::\"x\" rule used to live here\npermit(principal, action, resource);",
		"suffix.cedar":  `permit(principal is MyGroup, action, resource);`,
	}
	pdp := policy.New()
	if err := pdp.LoadSources(sources, nil); err != nil {
		t.Fatalf("load: %v", err)
	}
	got := pdp.DirectoryReferences()
	want := []string{"domain.cedar", "group.cedar", "spaced.cedar"}
	if !slices.Equal(got, want) {
		t.Fatalf("DirectoryReferences() = %v, want %v", got, want)
	}
}
