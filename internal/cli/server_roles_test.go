package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/policy"
)

func flagNames(cmd *cobra.Command) []string {
	var names []string
	cmd.Flags().VisitAll(func(f *pflag.Flag) { names = append(names, f.Name) })
	slices.Sort(names)
	return names
}

func subcommand(t *testing.T, parent *cobra.Command, name string) *cobra.Command {
	t.Helper()
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	t.Fatalf("omega server has no %q subcommand", name)
	return nil
}

// The combined server keeps every flag it had: each one belongs to the
// identity role, the policy role, or both, except the UI proxy flags,
// which need both roles in one process.
func TestServerRoleFlagsPartitionTheCombinedSet(t *testing.T) {
	server := newServerCommand()
	all := flagNames(server)
	ident := flagNames(subcommand(t, server, "identity"))
	pol := flagNames(subcommand(t, server, "policy"))

	union := slices.Clone(ident)
	for _, n := range pol {
		if !slices.Contains(union, n) {
			union = append(union, n)
		}
	}
	if !slices.Contains(ident, "domain-root-admin") || !slices.Contains(pol, "domain-root-admin") {
		t.Error("--domain-root-admin creates join tokens on the identity role and administers domains on the policy role, so both need it")
	}
	union = append(union, "ui-proxy", "ui-proxy-audience", "ui-proxy-max-token-ttl", "agent-scope")
	slices.Sort(union)
	if !slices.Equal(all, union) {
		t.Fatalf("combined flags %v\n!= identity + policy + ui-proxy + agent-scope %v", all, union)
	}
	for _, n := range []string{"ca-backend", "identity-source", "federate-with", "oidc-idp", "id-jag-idp", "k8s-attest", "token-exchange-audience", "join-token-id-prefix"} {
		if slices.Contains(pol, n) {
			t.Errorf("--%s is an identity flag but the policy role has it", n)
		}
	}
	for _, n := range []string{"scim-idp", "decision-recorder", "policy-bundle-signing-key", "authzen-search-entity-store"} {
		if slices.Contains(ident, n) {
			t.Errorf("--%s is a policy flag but the identity role has it", n)
		}
	}
}

func TestServerRoleCommands(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"policy role has no CA", []string{"policy", "--ca-backend", "vault-pki"}, "unknown flag: --ca-backend"},
		{"policy role has no UI proxy", []string{"policy", "--ui-proxy", "spiffe://omega.local/ui"}, "unknown flag: --ui-proxy"},
		{"identity role has no SCIM", []string{"identity", "--scim-idp", "name=corp"}, "unknown flag: --scim-idp"},
		{"identity role has no UI proxy", []string{"identity", "--ui-proxy", "spiffe://omega.local/ui"}, "unknown flag: --ui-proxy"},
		{"identity role has no agent scope", []string{"identity", "--agent-scope", "agent=spiffe://omega.local/nodes/,ids=spiffe://omega.local/k8s/"}, "unknown flag: --agent-scope"},
		{"unknown role", []string{"polcy"}, "unknown command"},
		{"policy role checks the trust domain", []string{"policy", "--trust-domain", "Not A Domain"}, "trust domain"},
		{"policy role checks the public URL", []string{"policy", "--issuer-url", "http://pdp.example.com"}, "https"},
		{"policy role needs --client-ca for --require-auth", []string{"policy", "--require-auth"}, "client-ca"},
		{"identity role needs --client-ca for --require-auth", []string{"identity", "--require-auth"}, "client-ca"},
		{"identity role keeps the k8s audience check", []string{"identity", "--k8s-attest"}, "k8s-token-audience"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newServerCommand()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs(append(tc.args, "--data-dir", t.TempDir()))
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// On the identity role a Domain or Group rule would match nothing, so a
// forbid on a domain would be skipped; the role refuses to load it, at
// startup and on reload.
func TestIdentityRoleRefusesDirectoryPolicies(t *testing.T) {
	dir := t.TempDir()
	forbid := `forbid(principal in Domain::"media", action == Action::"token.exchange", resource);`
	if err := os.WriteFile(filepath.Join(dir, "deny.cedar"), []byte(forbid), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newServerCommand()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"identity", "--data-dir", t.TempDir(), "--policy-dir", dir})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "deny.cedar") {
		t.Fatalf("want the identity role to refuse deny.cedar, got %v", err)
	}

	for _, role := range []api.Role{api.RoleAll, api.RolePolicy} {
		if err := loadPolicyDir(policy.New(), dir, role); err != nil {
			t.Errorf("%s role: %v", role, err)
		}
	}

	// A reload that brings in such a rule leaves the previous set in force.
	ok := t.TempDir()
	permit := `permit(principal == Spiffe::"spiffe://omega.local/a", action, resource);`
	if err := os.WriteFile(filepath.Join(ok, "p.cedar"), []byte(permit), 0o600); err != nil {
		t.Fatal(err)
	}
	pdp := policy.New()
	if err := loadPolicyDir(pdp, ok, api.RoleIdentity); err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ok, "deny.cedar"), []byte(forbid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadPolicyDir(pdp, ok, api.RoleIdentity); err == nil {
		t.Fatal("the reload must be refused")
	}
	if got := pdp.FilePolicies(); len(got) != 1 || got["p.cedar"] == "" {
		t.Fatalf("a refused reload replaced the policies in force: %v", got)
	}
}
