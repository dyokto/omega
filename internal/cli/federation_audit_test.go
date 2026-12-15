package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/dyokto/omega/internal/server/federation"
	"github.com/dyokto/omega/internal/server/storage"
)

func TestRecordFederationEvent(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "omega.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	recordFederationEvent(ctx, store, federation.Event{Action: federation.EventSwitched, TrustDomain: "omega.beta", Endpoint: "https://west.beta", Previous: "https://east.beta", LastSuccess: at, Errors: []string{"https://east.beta: status 503"}})
	recordFederationEvent(ctx, store, federation.Event{Action: federation.EventStale, TrustDomain: "omega.beta", Previous: "https://west.beta", LastSuccess: at})

	evs, err := store.ListAudit(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		decision string
		payload  map[string]any
	}{
		{"ok", map[string]any{"action": "switched", "trust_domain": "omega.beta", "endpoint": "https://west.beta", "previous": "https://east.beta", "last_success": "2026-12-01T00:00:00Z", "errors": []any{"https://east.beta: status 503"}}},
		{"error", map[string]any{"action": "stale", "trust_domain": "omega.beta", "previous": "https://west.beta", "last_success": "2026-12-01T00:00:00Z"}},
	}
	if len(evs) != len(cases) {
		t.Fatalf("got %d audit rows, want %d", len(evs), len(cases))
	}
	for i, tc := range cases {
		ev := evs[i]
		if ev.Kind != "federation.peer" || ev.Actor != "omega-server" || ev.Decision != tc.decision {
			t.Errorf("row %d: kind %q actor %q decision %q", i, ev.Kind, ev.Actor, ev.Decision)
		}
		var got map[string]any
		if err := json.Unmarshal(ev.Payload, &got); err != nil {
			t.Fatal(err)
		}
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(tc.payload)
		if string(gb) != string(wb) {
			t.Errorf("row %d payload = %s, want %s", i, gb, wb)
		}
	}
}
