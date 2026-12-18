package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/metrics"
	"github.com/dyokto/omega/internal/server/storage"
)

// AgentScope lets a node agent obtain SVIDs for the workloads it
// attests under --require-auth (ADR 0032). Agent names the agents, IDs
// the identities they may request. Each is a SPIFFE ID, or a prefix
// ending in "/" that matches every ID below it.
type AgentScope struct {
	Agent string
	IDs   string
}

// AgentScopeLimits is what no agent may obtain, whatever its scope:
// the identities that carry authority on this control plane.
type AgentScopeLimits struct {
	TrustDomain       spiffeid.TrustDomain
	RootAdmins        []string
	UIProxies         []string
	DecisionRecorders []string
}

// ParseAgentScopePattern returns the canonical form of a SPIFFE ID or
// of a prefix ending in "/". Either must name at least one path
// segment: a prefix can never cover a whole trust domain, and the trust
// domain's own ID is never a pattern.
func ParseAgentScopePattern(p string) (string, error) {
	p = strings.TrimSpace(p)
	if prefix, ok := strings.CutSuffix(p, "/"); ok {
		id, err := spiffeid.FromString(prefix)
		if err != nil {
			return "", err
		}
		if id.Path() == "" {
			return "", fmt.Errorf("%q covers the whole trust domain; name a path below it", p)
		}
		return id.String() + "/", nil
	}
	id, err := spiffeid.FromString(p)
	if err != nil {
		return "", err
	}
	if id.Path() == "" {
		return "", fmt.Errorf("%q is the trust domain's own ID; name a path below it", p)
	}
	return id.String(), nil
}

// patternCovers reports whether pattern matches id, where id may itself
// be a pattern: a prefix covers everything below it and itself.
func patternCovers(pattern, id string) bool {
	if pattern == id {
		return true
	}
	return strings.HasSuffix(pattern, "/") && strings.HasPrefix(id, pattern)
}

func patternsOverlap(a, b string) bool { return patternCovers(a, b) || patternCovers(b, a) }

// ValidateAgentScopes canonicalises scopes and refuses a configuration
// in which an agent's scope reaches an identity with authority of its
// own (another agent, a root admin, a --ui-proxy or a decision
// recorder), or in which an agent is itself a root admin or a
// --ui-proxy. Requests are checked against the identities on their own
// (agentScopeFor), so a scope set without this check still issues none
// of them; failing here makes the mistake visible at start.
func ValidateAgentScopes(scopes []AgentScope, lim AgentScopeLimits) ([]AgentScope, error) {
	out := make([]AgentScope, 0, len(scopes))
	for _, sc := range scopes {
		agent, err := ParseAgentScopePattern(sc.Agent)
		if err != nil {
			return nil, fmt.Errorf("agent %q: %w", sc.Agent, err)
		}
		ids, err := ParseAgentScopePattern(sc.IDs)
		if err != nil {
			return nil, fmt.Errorf("ids %q: %w", sc.IDs, err)
		}
		if td := spiffeid.RequireFromString(strings.TrimSuffix(ids, "/")).TrustDomain(); td != lim.TrustDomain {
			return nil, fmt.Errorf("ids %q is not in this server's trust domain %q", ids, lim.TrustDomain.Name())
		}
		// A --client-ca that also accepts a federated root would
		// otherwise let that domain's nodes act as agents here.
		if td := spiffeid.RequireFromString(strings.TrimSuffix(agent, "/")).TrustDomain(); td != lim.TrustDomain {
			return nil, fmt.Errorf("agent %q is not in this server's trust domain %q", agent, lim.TrustDomain.Name())
		}
		out = append(out, AgentScope{Agent: agent, IDs: ids})
	}
	for _, sc := range out {
		for _, other := range out {
			if patternsOverlap(sc.IDs, other.Agent) {
				return nil, fmt.Errorf("ids %q overlaps agent %q: an agent must not obtain an agent identity", sc.IDs, other.Agent)
			}
		}
		for _, list := range []struct {
			flag string
			ids  []string
		}{
			{"--domain-root-admin", lim.RootAdmins},
			{"--ui-proxy", lim.UIProxies},
			{"--decision-recorder", lim.DecisionRecorders},
		} {
			for _, id := range list.ids {
				if patternsOverlap(sc.IDs, id) {
					return nil, fmt.Errorf("ids %q overlaps %s %q", sc.IDs, list.flag, id)
				}
				// An agent may also record decisions; it must not also be
				// an admin or a proxy, whose authority would then come with
				// the agent's key.
				if list.flag != "--decision-recorder" && patternsOverlap(sc.Agent, id) {
					return nil, fmt.Errorf("agent %q overlaps %s %q", sc.Agent, list.flag, id)
				}
			}
		}
	}
	return out, nil
}

// WithAgentScopes sets the agent scopes. They are expected to have
// passed ValidateAgentScopes; they apply only under --require-auth.
func (s *Server) WithAgentScopes(scopes []AgentScope) *Server {
	s.agentScopes = slices.Clone(scopes)
	return s
}

// issuanceRefusal is a refused issuance: the status, a fixed reason
// for the audit row and the metric, and the message for the caller.
type issuanceRefusal struct {
	status int
	reason string
	err    error
}

func refuseIssuance(status int, reason string, format string, args ...any) *issuanceRefusal {
	return &issuanceRefusal{status: status, reason: reason, err: fmt.Errorf(format, args...)}
}

// agentScopeFor decides whether caller, which is not requested, may
// obtain requested as an agent. It returns the scope that allows it, or
// the refusal.
func (s *Server) agentScopeFor(ctx context.Context, caller, requested string) (string, *issuanceRefusal) {
	var scopes []AgentScope
	for _, sc := range s.agentScopes {
		if patternCovers(sc.Agent, caller) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		return "", refuseIssuance(http.StatusForbidden, "not-agent",
			"caller %q may not issue an SVID for a different identity %q (self-renewal only; a node agent needs an --agent-scope)", caller, requested)
	}
	// Out of scope is decided first, so a refusal says nothing about
	// which identities outside the scope hold authority.
	scope := ""
	for _, sc := range scopes {
		if patternCovers(sc.IDs, requested) {
			scope = sc.IDs
			break
		}
	}
	if scope == "" {
		return "", refuseIssuance(http.StatusForbidden, "out-of-scope",
			"agent %q may not obtain %q: it is outside the agent's --agent-scope", caller, requested)
	}
	for _, sc := range s.agentScopes {
		if patternCovers(sc.Agent, requested) {
			return "", refuseIssuance(http.StatusForbidden, "agent-identity",
				"agent %q may not obtain %q: it is an agent identity", caller, requested)
		}
	}
	if slices.Contains(s.domains.rootAdmins, requested) || slices.Contains(s.uiProxy.Proxies, requested) || s.mayRecordDecisions(requested) {
		return "", refuseIssuance(http.StatusForbidden, "privileged",
			"agent %q may not obtain %q: it is a root admin, --ui-proxy or decision recorder", caller, requested)
	}
	admin, err := s.store.IsDomainAdmin(ctx, requested)
	if err != nil {
		return "", refuseIssuance(http.StatusInternalServerError, "error", "check domain admins: %v", err)
	}
	if admin {
		return "", refuseIssuance(http.StatusForbidden, "privileged",
			"agent %q may not obtain %q: it administers a domain", caller, requested)
	}
	return scope, nil
}

// inAgentScope reports whether some --agent-scope lets an agent request
// id, so an agent could hold it.
func (s *Server) inAgentScope(id string) bool {
	for _, sc := range s.agentScopes {
		if patternCovers(sc.IDs, id) {
			return true
		}
	}
	return false
}

// authorizeAdminGrant refuses to make admin a domain admin when an agent
// could obtain admin's identity, unless the caller is a root admin: a
// domain admin is never issued through an agent (agentScopeFor), so a
// grant to a workload's ID would take its SVID away. It answers and
// audits the refusal under kind and returns false.
func (s *Server) authorizeAdminGrant(w http.ResponseWriter, r *http.Request, kind, domain string, admins []string) bool {
	if !s.requireAuth || len(s.agentScopes) == 0 {
		return true
	}
	caller := CallerSPIFFEID(r.Context())
	if slices.Contains(s.domains.rootAdmins, caller) {
		return true
	}
	for _, a := range admins {
		if !s.inAgentScope(a) {
			continue
		}
		s.auditGrantRefusal(r, kind, caller, domain, a)
		writeErr(w, http.StatusForbidden, fmt.Errorf("%q is in an --agent-scope: only a --domain-root-admin may make it a domain admin, since agents are then refused its SVID", a))
		return false
	}
	return true
}

// auditGrantRefusal records a refused admin grant like an issuance
// refusal: in the chain, at most once per refusalAuditWindow for each
// caller, route and principal, with a count of the ones in between, and
// retried on the next refusal when the row could not be written.
func (s *Server) auditGrantRefusal(r *http.Request, kind, caller, domain, principal string) {
	key := caller + "\x00grant\x00" + kind + "\x00" + principal
	ok, suppressed := s.refusals.allow(key, time.Now())
	if !ok {
		slog.Debug("admin grant refusal suppressed", "caller", caller, "domain", domain, "principal", principal)
		return
	}
	payload := map[string]any{"principal": principal, "reason": "principal is in an --agent-scope"}
	if suppressed > 0 {
		payload["suppressed"] = suppressed
	}
	if err := s.appendAudit(r.Context(), storage.AuditEvent{
		Kind: kind, Actor: caller, Subject: domain, Decision: "deny",
		Payload: mustJSON(payload),
	}); err != nil {
		slog.Warn("admin grant refusal not audited; retrying on the next one", "caller", caller, "principal", principal, "err", err)
		s.refusals.unrecorded(key, suppressed+1, !errors.Is(err, storage.ErrNotLeader))
	}
}

// auditIssuanceRefusal records a refused issuance with the caller as
// actor. A caller gets at most one row per refusalAuditWindow for each
// reason and route; the next row counts the ones in between. An agent
// asking for an agent's or a privileged identity is limited per
// requested ID instead, so each identity it probed for is in the chain.
func (s *Server) auditIssuanceRefusal(r *http.Request, kind, caller, requested string, ref *issuanceRefusal) {
	metrics.SVIDIssueRefused.WithLabelValues(ref.reason).Inc()
	key := caller + "\x00issue-" + ref.reason + "\x00" + r.Pattern
	if ref.reason == "agent-identity" || ref.reason == "privileged" {
		key += "\x00" + requested
	}
	ok, suppressed := s.refusals.allow(key, time.Now())
	if !ok {
		slog.Debug("svid issuance refusal suppressed", "caller", caller, "requested", requested, "reason", ref.reason)
		return
	}
	payload := map[string]any{"route": r.Pattern, "reason": ref.reason}
	if suppressed > 0 {
		payload["suppressed"] = suppressed
	}
	if err := s.appendAudit(r.Context(), storage.AuditEvent{
		Kind: kind, Actor: caller, Subject: requested, Decision: "deny",
		Payload: mustJSON(payload),
	}); err != nil {
		s.refusals.unrecorded(key, suppressed+1, !errors.Is(err, storage.ErrNotLeader))
	}
}

// auditIssuance records an issued SVID. An issuance an agent made for a
// workload (scope set) is answered only once its row is written: the
// SVID is withheld with 500 if it cannot be, so every identity an agent
// obtained is in the chain. Self-renewal and issuance without
// --require-auth keep the best-effort row they always had.
func (s *Server) auditIssuance(w http.ResponseWriter, r *http.Request, scope string, ev storage.AuditEvent) bool {
	if scope == "" {
		s.audit(r.Context(), ev)
		return true
	}
	// A root admin may have made the ID a domain admin since
	// agentScopeFor looked, so look again now that the SVID is signed and
	// before it leaves. A grant that commits after this is a grant after
	// issuance: the SVID stays valid until it expires (ADR 0003).
	if s.beforeScopedReturn != nil {
		s.beforeScopedReturn()
	}
	admin, err := s.store.IsDomainAdmin(r.Context(), ev.Subject)
	if err != nil || admin {
		ref := refuseIssuance(http.StatusForbidden, "privileged",
			"agent %q may not obtain %q: it administers a domain", ev.Actor, ev.Subject)
		if err != nil {
			ref = refuseIssuance(http.StatusInternalServerError, "error", "check domain admins: %v", err)
		}
		s.auditIssuanceRefusal(r, ev.Kind, ev.Actor, ev.Subject, ref)
		writeErr(w, ref.status, ref.err)
		return false
	}
	if err := s.appendAudit(r.Context(), ev); err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("audit: %w; the SVID was not issued", err))
		return false
	}
	return true
}
