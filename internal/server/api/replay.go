package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/dyokto/omega/internal/server/storage"
)

// Replay rebuilds, from the audit chain alone, the domains and stored
// policies a prefix of the chain leaves in place, for `omega audit
// replay`. The database stays the record of current state; nothing in
// the server reads replayed state. The payload formats replayed here are
// the ones the handlers in this package write, which is why the replay
// lives next to them.

// ReplayDomains returns the domains that the change rows in events
// leave in place, in the shape GET /v1/domains lists them. events must
// start at the first row of the chain and be in seq order.
//
// A domain.create row carries the whole domain, a domain.delete row the
// domain as it was, and an admin row the principal granted or revoked.
// A "reverted" row undoes what the matching change row did, as the
// handler undid it in the database; when that change row was never
// written it undoes nothing.
func ReplayDomains(events []storage.AuditEvent) ([]storage.Domain, error) {
	state := map[string]storage.Domain{}
	undo := map[string]func(){}
	for _, ev := range events {
		switch ev.Kind {
		case "domain.create", "domain.delete", "domain.admin.add", "domain.admin.remove":
		default:
			continue
		}
		key := ev.Kind + "\x00" + ev.Subject + "\x00" + string(ev.Payload)
		switch ev.Decision {
		case "ok":
		case "reverted":
			if u := undo[key]; u != nil {
				u()
			}
			delete(undo, key)
			continue
		default:
			continue
		}
		u, err := applyDomainRow(state, ev)
		if err != nil {
			return nil, fmt.Errorf("audit row %d (%s): %w", ev.Seq, ev.Kind, err)
		}
		undo[key] = u
	}
	out := make([]storage.Domain, 0, len(state))
	for _, d := range state {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// applyDomainRow applies one change row and returns what undoes it, or
// nil when the row changed nothing.
func applyDomainRow(state map[string]storage.Domain, ev storage.AuditEvent) (func(), error) {
	name := ev.Subject
	switch ev.Kind {
	case "domain.create", "domain.delete":
		var d storage.Domain
		if err := json.Unmarshal(ev.Payload, &d); err != nil {
			return nil, fmt.Errorf("payload is not a domain: %w", err)
		}
		if d.Name != name {
			return nil, fmt.Errorf("payload names domain %q, row subject is %q", d.Name, name)
		}
		d.Admins = sortedAdmins(d.Admins)
		// Stored as Unix nanoseconds and listed in UTC, whatever offset
		// the request gave it.
		d.CreatedAt = time.Unix(0, d.CreatedAt.UnixNano()).UTC()
		if ev.Kind == "domain.create" {
			state[name] = d
			return func() { delete(state, name) }, nil
		}
		delete(state, name)
		return func() { state[name] = d }, nil
	}
	var p struct {
		Principal string `json:"principal"`
	}
	if err := json.Unmarshal(ev.Payload, &p); err != nil || p.Principal == "" {
		return nil, fmt.Errorf("payload carries no principal")
	}
	d, ok := state[name]
	if !ok {
		return nil, fmt.Errorf("domain %q is not in place at this row", name)
	}
	has := slices.Contains(d.Admins, p.Principal)
	set := func(admins []string) {
		d := state[name]
		d.Admins = sortedAdmins(admins)
		state[name] = d
	}
	add := func() { set(append(slices.Clone(state[name].Admins), p.Principal)) }
	remove := func() {
		set(slices.DeleteFunc(slices.Clone(state[name].Admins), func(a string) bool { return a == p.Principal }))
	}
	switch {
	case ev.Kind == "domain.admin.add" && !has:
		add()
		return remove, nil
	case ev.Kind == "domain.admin.remove" && has:
		remove()
		return add, nil
	}
	return nil, nil
}

func sortedAdmins(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	sort.Strings(out)
	return slices.Compact(out)
}

// ReplayPolicies returns the stored policies that the policy.* rows in
// events leave in place, in the shape GET /v1/policies lists them
// (without text, which the rows do not carry). Policies read from
// --policy-dir are not in the chain and are not returned. events must
// start at the first row of the chain and be in seq order.
func ReplayPolicies(events []storage.AuditEvent) ([]PolicyView, error) {
	state := map[string]storage.Policy{}
	for _, ev := range events {
		switch ev.Kind {
		case "policy.create", "policy.update", "policy.delete":
		default:
			continue
		}
		if ev.Decision != "ok" {
			continue
		}
		var p struct {
			NewDigest string `json:"new_digest"`
			Version   int64  `json:"version"`
		}
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return nil, fmt.Errorf("audit row %d (%s): payload: %w", ev.Seq, ev.Kind, err)
		}
		id := ev.Subject
		switch ev.Kind {
		case "policy.create":
			state[id] = storage.Policy{ID: id, Version: p.Version, Digest: p.NewDigest,
				CreatedBy: ev.Actor, CreatedAt: ev.Ts, UpdatedBy: ev.Actor, UpdatedAt: ev.Ts}
		case "policy.update":
			cur, ok := state[id]
			if !ok {
				return nil, fmt.Errorf("audit row %d (%s): policy %q is not in place at this row", ev.Seq, ev.Kind, id)
			}
			cur.Version, cur.Digest, cur.UpdatedBy, cur.UpdatedAt = p.Version, p.NewDigest, ev.Actor, ev.Ts
			state[id] = cur
		case "policy.delete":
			delete(state, id)
		}
	}
	out := make([]PolicyView, 0, len(state))
	for _, p := range state {
		out = append(out, storedView(p, false))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ReplayCut says where a replay stops: after the row with seq Seq, or,
// when At is set, before the first row written after At. A zero Seq
// and At is the state before the first row.
type ReplayCut struct {
	Seq int64
	At  time.Time
}

// Includes reports whether ev is before the cut. Rows are read in seq
// order and the replay stops at the first row it does not include, so
// a time cut is a prefix of the chain even where clocks went back.
func (c ReplayCut) Includes(ev storage.AuditEvent) bool {
	if !c.At.IsZero() {
		return !ev.Ts.After(c.At)
	}
	return ev.Seq <= c.Seq
}
