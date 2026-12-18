package policy_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dyokto/omega/internal/server/policy"
)

func TestDirectoryReferences(t *testing.T) {
	sources := map[string]string{
		"domain.cedar":   `forbid(principal in Domain::"media", action == Action::"token.exchange", resource);`,
		"group.cedar":    `permit(principal in Group :: "media:oncall", action, resource);`,
		"spaced.cedar":   "forbid(principal,action,resource) when { principal in Domain\n::\"x\" };",
		"spiffe.cedar":   `permit(principal == Spiffe::"spiffe://omega.local/Domain::x", action, resource);`,
		"comment.cedar":  "// a Group::\"x\" rule used to live here\npermit(principal, action, resource);",
		"suffix.cedar":   `permit(principal is MyGroup, action, resource);`,
		"isgroup.cedar":  `forbid(principal is Group, action == Action::"token.exchange", resource);`,
		"isdomain.cedar": "forbid(principal, action, resource) when { resource is Domain };",
		"isin.cedar":     `forbid(principal is Group in Group::"x", action, resource);`,
		"ns.cedar":       `permit(principal is Acme::Group, action, resource);`,
		"isgroups.cedar": `permit(principal is Groups, action, resource);`,
	}
	got := policy.DirectoryReferences(sources)
	want := []string{"domain.cedar", "group.cedar", "isdomain.cedar", "isgroup.cedar", "isin.cedar", "spaced.cedar"}
	if !slices.Equal(got, want) {
		t.Fatalf("DirectoryReferences() = %v, want %v", got, want)
	}
}

// The files are read once: what is checked is what gets installed, and a
// refused directory leaves the engine as it was.
func TestLoadDirWithout(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("p.cedar", `permit(principal == Spiffe::"spiffe://omega.local/a", action, resource);`)
	pdp := policy.New()
	if refs, err := pdp.LoadDirWithout(dir); err != nil || len(refs) != 0 {
		t.Fatalf("clean dir: refs=%v err=%v", refs, err)
	}
	write("deny.cedar", `forbid(principal in Domain::"media", action, resource);`)
	refs, err := pdp.LoadDirWithout(dir)
	if err != nil || !slices.Equal(refs, []string{"deny.cedar"}) {
		t.Fatalf("refs=%v err=%v", refs, err)
	}
	if got := pdp.FilePolicies(); len(got) != 1 || got["p.cedar"] == "" {
		t.Fatalf("a refused directory was installed: %v", got)
	}
}
