package oidc

import (
	"net/http"
	"time"
)

// SetClockForTest replaces the clock every IdP client in r reads.
func SetClockForTest(r *Registry, now func() time.Time) {
	for _, c := range r.idps {
		c.now = now
	}
}

// DiscoveryMaxAgeForTest exposes discoveryMaxAge to the external test package.
const DiscoveryMaxAgeForTest = discoveryMaxAge

// SetHTTPClientForTest replaces the HTTP client every IdP client in r uses.
func SetHTTPClientForTest(r *Registry, hc *http.Client) {
	for _, c := range r.idps {
		c.http = hc
	}
}

// DiscoveryStaleLimitForTest exposes discoveryStaleLimit to the external test package.
const DiscoveryStaleLimitForTest = discoveryStaleLimit
