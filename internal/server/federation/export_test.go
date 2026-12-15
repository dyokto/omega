package federation

import (
	"context"
	"time"
)

// SetNowForTest replaces the registry's clock. Call it before any poll.
func (r *Registry) SetNowForTest(now func() time.Time) { r.now = now }

// PollForTest runs one poll of the named peer, as Run does on its timer.
func (r *Registry) PollForTest(ctx context.Context, trustDomain string) {
	for _, p := range r.peers {
		if p.TrustDomain == trustDomain {
			r.refreshOne(ctx, p)
		}
	}
}
