package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/api"
	"github.com/dyokto/omega/internal/server/identity"
	"github.com/dyokto/omega/internal/server/policy"
	"github.com/dyokto/omega/internal/server/storage"
)

const (
	scopeAgent   = "spiffe://omega.local/nodes/n1"
	scopeAgent2  = "spiffe://omega.local/nodes/n2"
	scopeRoot    = "spiffe://omega.local/platform/root"
	scopeProxy   = "spiffe://omega.local/platform/ui"
	scopeWebload = "spiffe://omega.local/k8s/media/web"
)

type scopeEnv struct {
	srv   *httptest.Server
	tca   *testCA
	store *storage.Store
}

// newScopeServer is newAuthTestServer with agent scopes set directly,
// without ValidateAgentScopes, so the request-time checks are tested on
// their own.
func newScopeServer(t *testing.T, scopes []api.AgentScope, recorders ...string) *scopeEnv {
	return newScopeServerWith(t, scopes, nil, recorders...)
}

func newScopeServerWith(t *testing.T, scopes []api.AgentScope, configure func(*api.Server), recorders ...string) *scopeEnv {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "omega.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ca, err := identity.LoadOrCreate(filepath.Join(dir, "ca"), "omega.local")
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	server := api.NewServer(store, ca, policy.New()).
		WithRequireAuth(true).
		WithDomainRootAdmins([]string{scopeRoot}).
		WithUIProxies(api.UIProxyConfig{Proxies: []string{scopeProxy}}).
		WithDecisionRecorders(recorders).
		WithAgentScopes(scopes)
	if configure != nil {
		configure(server)
	}
	handler := server.Handler()
	tca := newTestCA(t)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tca.issue(t, "omega-server", "", []net.IP{net.ParseIP("127.0.0.1")})},
		ClientCAs:    tca.pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &scopeEnv{srv: srv, tca: tca, store: store}
}

func (e *scopeEnv) as(t *testing.T, id string) *http.Client {
	t.Helper()
	cert := e.tca.issue(t, "caller", id, nil)
	return clientWith(e.tca, &cert)
}

// x509 asks for an X.509-SVID for requested and returns the status and body.
func (e *scopeEnv) x509(t *testing.T, c *http.Client, requested string) (int, string) {
	t.Helper()
	resp, err := c.Post(e.srv.URL+"/v1/svid", "application/json", bytes.NewReader(svidBody(t, requested)))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (e *scopeEnv) jwt(t *testing.T, c *http.Client, requested string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(api.IssueJWTSVIDRequest{SPIFFEID: requested, Audience: []string{"a"}})
	resp, err := c.Post(e.srv.URL+"/v1/svid/jwt", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (e *scopeEnv) audit(t *testing.T) []storage.AuditEvent {
	t.Helper()
	evs, err := e.store.ListAudit(context.Background(), 0, 1000)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	return evs
}

var nodeScope = []api.AgentScope{{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/k8s/"}}

func TestAgentScope_IssuesWorkloadSVIDsAuditedAsAgent(t *testing.T) {
	e := newScopeServer(t, nodeScope)
	agent := e.as(t, scopeAgent)
	if code, body := e.x509(t, agent, scopeWebload); code != http.StatusOK {
		t.Fatalf("x509: %d %s", code, body)
	}
	if code, body := e.jwt(t, agent, scopeWebload); code != http.StatusOK {
		t.Fatalf("jwt: %d %s", code, body)
	}
	if code, body := e.x509(t, agent, scopeAgent); code != http.StatusOK {
		t.Fatalf("self-renewal: %d %s", code, body)
	}
	got := map[string]storage.AuditEvent{}
	for _, ev := range e.audit(t) {
		got[ev.Kind+" "+ev.Subject] = ev
	}
	for _, kind := range []string{"svid.issue.x509", "svid.issue.jwt"} {
		ev, ok := got[kind+" "+scopeWebload]
		if !ok {
			t.Fatalf("no %s row for the workload: %v", kind, got)
		}
		if ev.Actor != scopeAgent || ev.Decision != "ok" || !strings.Contains(string(ev.Payload), `"agent_scope":"spiffe://omega.local/k8s/"`) {
			t.Fatalf("%s row: %+v payload=%s", kind, ev, ev.Payload)
		}
	}
	self := got["svid.issue.x509 "+scopeAgent]
	if self.Actor != scopeAgent || strings.Contains(string(self.Payload), "agent_scope") {
		t.Fatalf("self-renewal row: %+v payload=%s", self, self.Payload)
	}
}

func TestAgentScope_Refusals(t *testing.T) {
	scopes := []api.AgentScope{
		{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/k8s/"},
		// Misconfigured on purpose: ValidateAgentScopes would refuse
		// these, and the request-time checks must refuse them anyway.
		{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/platform/"},
		{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/nodes/"},
		{Agent: "spiffe://omega.local/special/agent", IDs: "spiffe://omega.local/special/"},
	}
	// Each case gets its own server: refusals of one kind from one
	// caller share a once-a-minute audit row.
	setup := func(t *testing.T) *scopeEnv {
		e := newScopeServer(t, scopes, "spiffe://omega.local/platform/recorders/")
		if _, err := e.store.CreateDomain(context.Background(), storage.Domain{Name: "media", Admins: []string{"spiffe://omega.local/k8s/media/admin"}}); err != nil {
			t.Fatalf("create domain: %v", err)
		}
		return e
	}
	for _, tc := range []struct {
		name, caller, requested, reason string
	}{
		{"non-agent caller", scopeWebload, "spiffe://omega.local/k8s/media/db", "not-agent"},
		{"root admin is not an agent", scopeRoot, scopeWebload, "not-agent"},
		{"prefix is not the agent itself", "spiffe://omega.local/nodes", scopeWebload, "not-agent"},
		{"prefix boundary on the agent", "spiffe://omega.local/nodesX/n1", scopeWebload, "not-agent"},
		{"out of scope", scopeAgent, "spiffe://omega.local/other/web", "out-of-scope"},
		{"prefix boundary on the ids", scopeAgent, "spiffe://omega.local/k8s-evil/web", "out-of-scope"},
		{"another trust domain", scopeAgent, "spiffe://evil.example/k8s/media/web", "out-of-scope"},
		{"another agent", scopeAgent, scopeAgent2, "agent-identity"},
		{"an agent of another scope, outside this one", scopeAgent, "spiffe://omega.local/special/agent", "out-of-scope"},
		{"root admin", scopeAgent, scopeRoot, "privileged"},
		{"ui proxy", scopeAgent, scopeProxy, "privileged"},
		{"decision recorder", scopeAgent, "spiffe://omega.local/platform/recorders/r1", "privileged"},
		{"domain admin", scopeAgent, "spiffe://omega.local/k8s/media/admin", "privileged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t)
			c := e.as(t, tc.caller)
			for _, issue := range []func(*testing.T, *http.Client, string) (int, string){e.x509, e.jwt} {
				if code, body := issue(t, c, tc.requested); code != http.StatusForbidden {
					t.Fatalf("got %d %s, want 403", code, body)
				}
			}
			var rows int
			for _, ev := range e.audit(t) {
				if ev.Subject == tc.requested && ev.Actor == tc.caller {
					rows++
					if ev.Decision != "deny" || !strings.Contains(string(ev.Payload), `"reason":"`+tc.reason+`"`) {
						t.Fatalf("row: %+v payload=%s", ev, ev.Payload)
					}
				}
			}
			if rows != 2 {
				t.Fatalf("want one deny row per issuance kind, got %d", rows)
			}
		})
	}
	// An exact agent pattern covers only that ID.
	e := setup(t)
	c := e.as(t, "spiffe://omega.local/special/agent2")
	if code, body := e.x509(t, c, "spiffe://omega.local/special/w"); code != http.StatusForbidden {
		t.Fatalf("exact agent pattern matched another ID: %d %s", code, body)
	}
	if code, body := e.x509(t, e.as(t, "spiffe://omega.local/special/agent"), "spiffe://omega.local/special/w"); code != http.StatusOK {
		t.Fatalf("exact agent: %d %s", code, body)
	}
}

func TestAgentScope_RefusalsAreRateLimited(t *testing.T) {
	e := newScopeServer(t, nodeScope)
	agent := e.as(t, scopeAgent)
	for range 5 {
		if code, _ := e.x509(t, agent, "spiffe://omega.local/other/web"); code != http.StatusForbidden {
			t.Fatalf("got %d", code)
		}
	}
	var rows int
	for _, ev := range e.audit(t) {
		if ev.Decision == "deny" && ev.Actor == scopeAgent {
			rows++
		}
	}
	if rows != 1 {
		t.Fatalf("want 1 deny row in the window, got %d", rows)
	}
}

func TestValidateAgentScopes(t *testing.T) {
	lim := api.AgentScopeLimits{
		TrustDomain:       spiffeid.RequireTrustDomainFromString("omega.local"),
		RootAdmins:        []string{scopeRoot},
		UIProxies:         []string{scopeProxy},
		DecisionRecorders: []string{"spiffe://omega.local/nodes/"},
	}
	got, err := api.ValidateAgentScopes([]api.AgentScope{
		{Agent: " spiffe://omega.local/nodes/ ", IDs: "spiffe://omega.local/k8s/"},
		{Agent: scopeAgent, IDs: "spiffe://omega.local/vm/n1/web"},
	}, lim)
	if err != nil || len(got) != 2 || got[0].Agent != "spiffe://omega.local/nodes/" || got[1].IDs != "spiffe://omega.local/vm/n1/web" {
		t.Fatalf("got %+v, %v", got, err)
	}
	for name, sc := range map[string]api.AgentScope{
		"agent not a spiffe id":       {Agent: "https://x/", IDs: "spiffe://omega.local/k8s/"},
		"ids not a spiffe id":         {Agent: scopeAgent, IDs: "k8s/"},
		"ids whole trust domain":      {Agent: scopeAgent, IDs: "spiffe://omega.local/"},
		"ids the trust domain's ID":   {Agent: scopeAgent, IDs: "spiffe://omega.local"},
		"agent the trust domain's ID": {Agent: "spiffe://omega.local", IDs: "spiffe://omega.local/k8s/"},
		"agent whole trust domain":    {Agent: "spiffe://omega.local/", IDs: "spiffe://omega.local/k8s/"},
		"ids in another domain":       {Agent: scopeAgent, IDs: "spiffe://other.example/k8s/"},
		"agent in another domain":     {Agent: "spiffe://other.example/nodes/", IDs: "spiffe://omega.local/k8s/"},
		"ids cover the agents":        {Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/nodes/n1/"},
		"ids under the agent prefix":  {Agent: scopeAgent, IDs: "spiffe://omega.local/nodes/"},
		"ids cover a root admin":      {Agent: scopeAgent, IDs: "spiffe://omega.local/platform/"},
		"ids are a ui proxy":          {Agent: scopeAgent, IDs: scopeProxy},
		"agent is a root admin":       {Agent: scopeRoot, IDs: "spiffe://omega.local/k8s/"},
		"agent covers a ui proxy":     {Agent: "spiffe://omega.local/platform/", IDs: "spiffe://omega.local/k8s/"},
		"ids cover a recorder":        {Agent: "spiffe://omega.local/agents/", IDs: "spiffe://omega.local/nodes/x/"},
	} {
		if _, err := api.ValidateAgentScopes([]api.AgentScope{sc}, lim); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// One scope's ids must not reach another scope's agents.
	if _, err := api.ValidateAgentScopes([]api.AgentScope{
		{Agent: "spiffe://omega.local/a/", IDs: "spiffe://omega.local/k8s/"},
		{Agent: "spiffe://omega.local/k8s/agent", IDs: "spiffe://omega.local/vm/"},
	}, lim); err == nil {
		t.Error("ids covering another scope's agent: want an error")
	}
}

// I-1: a request outside the scope is refused as out of scope even when
// the ID holds authority, so a refusal does not reveal which IDs do.
func TestAgentScope_OutOfScopeBeforePrivileged(t *testing.T) {
	e := newScopeServer(t, nodeScope)
	for _, id := range []string{scopeRoot, scopeProxy, scopeAgent2} {
		code, body := e.x509(t, e.as(t, scopeAgent), id)
		if code != http.StatusForbidden || !strings.Contains(body, "outside the agent's --agent-scope") {
			t.Fatalf("%s: %d %s", id, code, body)
		}
	}
}

// L-2: an agent's issuance is answered only once its audit row is
// written; self-renewal keeps the best-effort row.
func TestAgentScope_IssuanceWithheldWhenAuditFails(t *testing.T) {
	for _, kind := range []string{"svid.issue.x509", "svid.issue.jwt"} {
		e := newScopeServerWith(t, nodeScope, func(s *api.Server) { s.FailAuditForTest(kind) })
		agent := e.as(t, scopeAgent)
		issue, self := e.x509, e.x509
		if kind == "svid.issue.jwt" {
			issue, self = e.jwt, e.jwt
		}
		if code, body := issue(t, agent, scopeWebload); code != http.StatusInternalServerError || strings.Contains(body, "BEGIN CERTIFICATE") {
			t.Fatalf("%s: scoped issuance without its audit row: %d %s", kind, code, body)
		}
		if code, body := self(t, agent, scopeAgent); code != http.StatusOK {
			t.Fatalf("%s: self-renewal: %d %s", kind, code, body)
		}
	}
}

// M-1: only a root admin may make an ID an agent can obtain a domain
// admin, since that takes the ID's SVID away from the agent.
func TestAgentScope_AdminGrantsInScope(t *testing.T) {
	e := newScopeServer(t, nodeScope)
	root := e.as(t, scopeRoot)
	post := func(c *http.Client, path, body string) int {
		t.Helper()
		resp, err := c.Post(e.srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	const teamAdmin = "spiffe://omega.local/teams/b/admin"
	if code := post(root, "/v1/domains", `{"name":"teamb","admins":["`+teamAdmin+`"]}`); code != http.StatusCreated {
		t.Fatalf("root creates teamb: %d", code)
	}
	team := e.as(t, teamAdmin)
	if code := post(team, "/v1/domains/teamb/admins", `{"principal":"`+scopeWebload+`"}`); code != http.StatusForbidden {
		t.Fatalf("teamb admin grants a workload ID: %d", code)
	}
	if code := post(team, "/v1/domains", `{"name":"teamb.x","admins":["`+scopeWebload+`"]}`); code != http.StatusForbidden {
		t.Fatalf("teamb admin creates a domain with a workload admin: %d", code)
	}
	if code := post(team, "/v1/domains/teamb/admins", `{"principal":"spiffe://omega.local/teams/b/other"}`); code != http.StatusOK && code != http.StatusCreated && code != http.StatusNoContent {
		t.Fatalf("an ID outside every scope: %d", code)
	}
	if code, body := e.x509(t, e.as(t, scopeAgent), scopeWebload); code != http.StatusOK {
		t.Fatalf("the workload keeps its SVID: %d %s", code, body)
	}
	var denied int
	for _, ev := range e.audit(t) {
		if ev.Actor == teamAdmin && ev.Decision == "deny" && strings.Contains(string(ev.Payload), "agent-scope") {
			denied++
		}
	}
	if denied != 2 {
		t.Fatalf("want both refusals audited, got %d", denied)
	}
	// A root admin may, and the request-time check then refuses the ID.
	if code := post(root, "/v1/domains/teamb/admins", `{"principal":"`+scopeWebload+`"}`); code >= 300 {
		t.Fatalf("root admin grant: %d", code)
	}
	if code, _ := e.x509(t, e.as(t, scopeAgent), scopeWebload); code != http.StatusForbidden {
		t.Fatalf("a domain admin was issued through the agent: %d", code)
	}
}

// Probing for privileged identities leaves a row for each one tried;
// other refusals share one row a minute.
func TestAgentScope_PrivilegedProbesAuditedPerID(t *testing.T) {
	scopes := []api.AgentScope{
		{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/k8s/"},
		{Agent: "spiffe://omega.local/nodes/", IDs: "spiffe://omega.local/platform/"},
	}
	e := newScopeServer(t, scopes)
	agent := e.as(t, scopeAgent)
	for _, id := range []string{scopeRoot, scopeProxy, scopeRoot, "spiffe://omega.local/other/a", "spiffe://omega.local/other/b"} {
		if code, _ := e.x509(t, agent, id); code != http.StatusForbidden {
			t.Fatalf("%s: got %d", id, code)
		}
	}
	rows := map[string]int{}
	for _, ev := range e.audit(t) {
		if ev.Decision == "deny" && ev.Actor == scopeAgent {
			rows[ev.Subject]++
		}
	}
	if rows[scopeRoot] != 1 || rows[scopeProxy] != 1 || rows["spiffe://omega.local/other/a"]+rows["spiffe://omega.local/other/b"] != 1 {
		t.Fatalf("deny rows by subject: %v", rows)
	}
}

// A grant that commits between the request-time check and the end of
// signing still keeps the SVID from the agent.
func TestAgentScope_GrantRacingIssuance(t *testing.T) {
	var store *storage.Store
	e := newScopeServerWith(t, nodeScope, func(s *api.Server) {
		s.BeforeScopedReturnForTest(func() {
			if _, err := store.AddDomainAdmin(context.Background(), "teamb", scopeWebload); err != nil {
				t.Errorf("grant: %v", err)
			}
		})
	})
	store = e.store
	if _, err := store.CreateDomain(context.Background(), storage.Domain{Name: "teamb", Admins: []string{scopeRoot}}); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	agent := e.as(t, scopeAgent)
	if code, body := e.x509(t, agent, scopeWebload); code != http.StatusForbidden || strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("x509 after a racing grant: %d %s", code, body)
	}
	if code, body := e.jwt(t, agent, scopeWebload); code != http.StatusForbidden || strings.Contains(body, "token") {
		t.Fatalf("jwt after a racing grant: %d %s", code, body)
	}
	denied := map[string]bool{}
	for _, ev := range e.audit(t) {
		if ev.Subject != scopeWebload {
			continue
		}
		if ev.Decision == "ok" {
			t.Fatalf("issuance audited as ok: %+v", ev)
		}
		if ev.Actor == scopeAgent && strings.Contains(string(ev.Payload), `"privileged"`) {
			denied[ev.Kind] = true
		}
	}
	if !denied["svid.issue.x509"] || !denied["svid.issue.jwt"] {
		t.Fatalf("racing refusals not audited: %v", denied)
	}
}

// A refused grant whose row could not be written is recorded with the
// next refusal, which counts it.
func TestAgentScope_GrantRefusalAuditRetried(t *testing.T) {
	var srv *api.Server
	e := newScopeServerWith(t, nodeScope, func(s *api.Server) { srv = s })
	const teamAdmin = "spiffe://omega.local/teams/b/admin"
	if _, err := e.store.CreateDomain(context.Background(), storage.Domain{Name: "teamb", Admins: []string{teamAdmin}}); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	team := e.as(t, teamAdmin)
	grant := func() int {
		t.Helper()
		resp, err := team.Post(e.srv.URL+"/v1/domains/teamb/admins", "application/json", strings.NewReader(`{"principal":"`+scopeWebload+`"}`))
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	srv.FailAuditForTest("domain.admin.add")
	if code := grant(); code != http.StatusForbidden {
		t.Fatalf("grant with the audit down: %d", code)
	}
	srv.FailAuditForTest("none")
	if code := grant(); code != http.StatusForbidden {
		t.Fatalf("grant: %d", code)
	}
	var rows []storage.AuditEvent
	for _, ev := range e.audit(t) {
		if ev.Kind == "domain.admin.add" && ev.Decision == "deny" {
			rows = append(rows, ev)
		}
	}
	if len(rows) != 1 || !strings.Contains(string(rows[0].Payload), `"suppressed":1`) {
		t.Fatalf("want one deny row counting the unrecorded one: %+v", rows)
	}
}
