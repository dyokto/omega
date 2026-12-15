package federation_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/dyokto/omega/internal/server/federation"
	"github.com/dyokto/omega/internal/server/metrics"
)

// regionEndpoint is a fake bundle endpoint for one region of a peer trust
// domain. It serves tdf at /v1/spiffe-bundle while up, and 503 while down.
type regionEndpoint struct {
	srv  *httptest.Server
	up   atomic.Bool
	hits atomic.Int64
}

func newRegionEndpoint(t *testing.T, tdf []byte) *regionEndpoint {
	t.Helper()
	e := &regionEndpoint{}
	e.up.Store(true)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		if !e.up.Load() {
			http.Error(w, "region down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path != "/v1/spiffe-bundle" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(tdf)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// eventLog collects the registry's events.
type eventLog struct {
	mu  sync.Mutex
	evs []federation.Event
}

func (l *eventLog) add(ev federation.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evs = append(l.evs, ev)
}

func (l *eventLog) actions() []federation.EventAction {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]federation.EventAction, len(l.evs))
	for i, ev := range l.evs {
		out[i] = ev.Action
	}
	return out
}

func (l *eventLog) last() federation.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.evs[len(l.evs)-1]
}

// peerTDF returns a TDF document for td with one fresh anchor and the
// anchor's PEM.
func peerTDF(t *testing.T, td string, hint time.Duration) (tdf, pemBytes []byte) {
	t.Helper()
	pemBytes, _, cert := newSelfSignedCA(t, td+" CA")
	return marshalTDF(t, spiffeid.RequireTrustDomainFromString(td), []*x509.Certificate{cert}, hint, 1), pemBytes
}

// metricValue reads one gauge or counter series.
func metricValue(t *testing.T, m prometheus.Metric) float64 {
	t.Helper()
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		t.Fatalf("read metric: %v", err)
	}
	if out.Gauge != nil {
		return out.Gauge.GetValue()
	}
	return out.Counter.GetValue()
}

func health(t *testing.T, r *federation.Registry, td string) federation.PeerHealth {
	t.Helper()
	for _, h := range r.Health() {
		if h.TrustDomain == td {
			return h
		}
	}
	t.Fatalf("no health entry for %s", td)
	return federation.PeerHealth{}
}

func TestRegistryFailoverAcrossEndpoints(t *testing.T) {
	const td = "omega.failover"
	tdf, peerPEM := peerTDF(t, td, 0)
	east := newRegionEndpoint(t, tdf)
	west := newRegionEndpoint(t, tdf)
	south := newRegionEndpoint(t, tdf)

	ownPEM, _, _ := newSelfSignedCA(t, "Omega Alpha CA")
	r := newRegistry(t, spiffeid.RequireTrustDomainFromString("omega.alpha"), ownPEM, []federation.PeerConfig{
		{TrustDomain: td, URL: east.srv.URL, FallbackURLs: []string{west.srv.URL, south.srv.URL}},
	}, time.Minute)
	var log eventLog
	r.OnEvent(log.add)

	type step struct {
		name         string
		up           [3]bool // east, west, south
		wantEndpoint *regionEndpoint
		wantEvent    federation.EventAction // "" for none
	}
	steps := []step{
		{"primary answers", [3]bool{true, true, true}, east, ""},
		{"primary down, first fallback", [3]bool{false, true, true}, west, federation.EventSwitched},
		{"two down, last fallback", [3]bool{false, false, true}, south, federation.EventSwitched},
		{"primary back", [3]bool{true, false, true}, east, federation.EventSwitched},
		{"primary still up", [3]bool{true, true, true}, east, ""},
	}
	ctx := t.Context()
	for _, st := range steps {
		before := len(log.actions())
		for i, e := range []*regionEndpoint{east, west, south} {
			e.up.Store(st.up[i])
			e.hits.Store(0)
		}
		r.PollForTest(ctx, td)

		if got := string(r.Bundles()[td]); got != string(peerPEM) {
			t.Fatalf("%s: bundle not served", st.name)
		}
		h := health(t, r, td)
		if h.Endpoint != st.wantEndpoint.srv.URL || h.Stale {
			t.Fatalf("%s: health = %+v, want endpoint %s, not stale", st.name, h, st.wantEndpoint.srv.URL)
		}
		// Endpoints after the one that answered are not asked.
		order := []*regionEndpoint{east, west, south}
		answered := slices.Index(order, st.wantEndpoint)
		for i, e := range order {
			if want := int64(0); i > answered && e.hits.Load() != want {
				t.Errorf("%s: endpoint %d was asked after an earlier one answered", st.name, i)
			}
		}
		acts := log.actions()[before:]
		switch {
		case st.wantEvent == "" && len(acts) != 0:
			t.Errorf("%s: unexpected events %v", st.name, acts)
		case st.wantEvent != "" && (len(acts) != 1 || acts[0] != st.wantEvent):
			t.Errorf("%s: events %v, want [%s]", st.name, acts, st.wantEvent)
		}
		if gauge := metricValue(t, metrics.FederationPeerEndpoint.WithLabelValues(td, st.wantEndpoint.srv.URL)); gauge != 1 {
			t.Errorf("%s: omega_federation_peer_endpoint for the answering endpoint = %v, want 1", st.name, gauge)
		}
	}

	if ev := log.evs[0]; ev.Previous != east.srv.URL || ev.Endpoint != west.srv.URL || len(ev.Errors) != 1 || !strings.HasPrefix(ev.Errors[0], east.srv.URL+": ") {
		t.Errorf("first switch event = %+v", ev)
	}
	if got := metricValue(t, metrics.FederationPeerEndpoint.WithLabelValues(td, west.srv.URL)); got != 0 {
		t.Errorf("omega_federation_peer_endpoint for a standby endpoint = %v, want 0", got)
	}
	if got := metricValue(t, metrics.FederationFetches.WithLabelValues(td, east.srv.URL, "error")); got != 2 {
		t.Errorf("fetch errors on the primary = %v, want 2", got)
	}
}

func TestRegistryKeepsLastBundleAndReportsStale(t *testing.T) {
	const td = "omega.stale"
	tdf, peerPEM := peerTDF(t, td, 0)
	east := newRegionEndpoint(t, tdf)
	west := newRegionEndpoint(t, tdf)

	ownPEM, _, _ := newSelfSignedCA(t, "Omega Alpha CA")
	r := newRegistry(t, spiffeid.RequireTrustDomainFromString("omega.alpha"), ownPEM, []federation.PeerConfig{
		{TrustDomain: td, URL: east.srv.URL, FallbackURLs: []string{west.srv.URL}},
	}, time.Minute)
	var log eventLog
	r.OnEvent(log.add)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	now := start
	r.SetNowForTest(func() time.Time { return now })
	ctx := t.Context()

	r.PollForTest(ctx, td)
	east.up.Store(false)
	west.up.Store(false)

	steps := []struct {
		name      string
		after     time.Duration
		wantStale bool
		wantEvent federation.EventAction
	}{
		// Still within the 1m refresh interval: nothing to report yet.
		{"missed poll inside the refresh interval", 30 * time.Second, false, ""},
		{"past the refresh interval", 61 * time.Second, true, federation.EventStale},
		{"still down", 5 * time.Minute, true, ""},
	}
	for _, st := range steps {
		before := len(log.actions())
		now = start.Add(st.after)
		r.PollForTest(ctx, td)
		if got := string(r.Bundles()[td]); got != string(peerPEM) {
			t.Fatalf("%s: the last bundle fetched must stay in service", st.name)
		}
		if h := health(t, r, td); h.Stale != st.wantStale || !h.LastSuccess.Equal(start) {
			t.Fatalf("%s: health = %+v", st.name, h)
		}
		if got, want := metricValue(t, metrics.FederationPeerStale.WithLabelValues(td)), map[bool]float64{true: 1}[st.wantStale]; got != want {
			t.Errorf("%s: omega_federation_peer_stale = %v, want %v", st.name, got, want)
		}
		acts := log.actions()[before:]
		if (st.wantEvent == "" && len(acts) != 0) || (st.wantEvent != "" && !slices.Equal(acts, []federation.EventAction{st.wantEvent})) {
			t.Errorf("%s: events %v, want %q", st.name, acts, st.wantEvent)
		}
	}
	if ev := log.last(); ev.Previous != east.srv.URL || ev.Endpoint != "" || len(ev.Errors) != 2 || !ev.LastSuccess.Equal(start) {
		t.Errorf("stale event = %+v", ev)
	}

	west.up.Store(true)
	now = start.Add(6 * time.Minute)
	r.PollForTest(ctx, td)
	if h := health(t, r, td); h.Stale || h.Endpoint != west.srv.URL || !h.LastSuccess.Equal(now) {
		t.Fatalf("after recovery: health = %+v", h)
	}
	if ev := log.last(); ev.Action != federation.EventRecovered || ev.Endpoint != west.srv.URL || ev.Previous != east.srv.URL {
		t.Errorf("recovery event = %+v", ev)
	}
	if got := metricValue(t, metrics.FederationPeerStale.WithLabelValues(td)); got != 0 {
		t.Errorf("omega_federation_peer_stale after recovery = %v, want 0", got)
	}
	if got := metricValue(t, metrics.FederationPeerLastSuccess.WithLabelValues(td)); got != float64(now.Unix()) {
		t.Errorf("omega_federation_peer_last_success_timestamp_seconds = %v, want %v", got, now.Unix())
	}
}

// A non-200 answer embeds the peer's body in the error; the event (and so
// the audit row) carries only a bounded prefix of it.
func TestRegistryEventErrorsAreBounded(t *testing.T) {
	const td = "omega.noisy"
	tdf, _ := peerTDF(t, td, 0)
	noisy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, strings.Repeat("x", 64<<10), http.StatusInternalServerError)
	}))
	t.Cleanup(noisy.Close)
	good := newRegionEndpoint(t, tdf)

	ownPEM, _, _ := newSelfSignedCA(t, "Omega Alpha CA")
	r := newRegistry(t, spiffeid.RequireTrustDomainFromString("omega.alpha"), ownPEM, []federation.PeerConfig{
		{TrustDomain: td, URL: good.srv.URL, FallbackURLs: []string{noisy.URL}},
	}, time.Minute)
	var log eventLog
	r.OnEvent(log.add)
	r.PollForTest(t.Context(), td)
	good.up.Store(false)
	r.SetNowForTest(func() time.Time { return time.Now().Add(time.Hour) })
	r.PollForTest(t.Context(), td)

	ev := log.last()
	if ev.Action != federation.EventStale || len(ev.Errors) != 2 {
		t.Fatalf("event = %+v", ev)
	}
	for _, e := range ev.Errors {
		if len(e) > 512 {
			t.Errorf("error line is %d bytes, want it capped", len(e))
		}
	}
	if !strings.HasSuffix(ev.Errors[1], "...(truncated)") {
		t.Errorf("long error line not marked truncated: %q", ev.Errors[1][len(ev.Errors[1])-40:])
	}
}

// A peer that has never answered has nothing in service, so it is stale
// but no stale event goes out (there is no bundle to warn about).
func TestRegistryNeverReachedPeerIsStaleWithoutEvent(t *testing.T) {
	const td = "omega.never"
	ownPEM, _, _ := newSelfSignedCA(t, "Omega Alpha CA")
	r := newRegistry(t, spiffeid.RequireTrustDomainFromString("omega.alpha"), ownPEM, []federation.PeerConfig{
		{TrustDomain: td, URL: "http://127.0.0.1:1", FallbackURLs: []string{"http://127.0.0.1:2"}},
	}, time.Minute)
	var log eventLog
	r.OnEvent(log.add)
	r.PollForTest(t.Context(), td)
	if _, ok := r.Bundles()[td]; ok {
		t.Fatal("unreachable peer must not appear in the bundle map")
	}
	if h := health(t, r, td); !h.Stale || h.Endpoint != "" {
		t.Fatalf("health = %+v", h)
	}
	if acts := log.actions(); len(acts) != 0 {
		t.Fatalf("events %v, want none", acts)
	}
}

// Failing over must not weaken endpoint authentication: a fallback that
// presents the wrong SPIFFE ID is skipped like an unreachable one.
func TestRegistryFailoverKeepsHTTPSSPIFFEVerification(t *testing.T) {
	const td = "omega.beta"
	caPEM, goodCert, id, caCert := newSPIFFEEndpoint(t, td, "/control-plane")
	_, rogueCert, _, _ := newSPIFFEEndpoint(t, td, "/control-plane") // same ID, different CA
	good := startSPIFFEPeer(t, goodCert, spiffeid.RequireTrustDomainFromString(td), []*x509.Certificate{caCert})
	rogue := startSPIFFEPeer(t, rogueCert, spiffeid.RequireTrustDomainFromString(td), []*x509.Certificate{caCert})
	down := httptest.NewUnstartedServer(http.NotFoundHandler())
	down.TLS = &tls.Config{Certificates: []tls.Certificate{goodCert}, MinVersion: tls.VersionTLS12}
	down.StartTLS()
	downURL := down.URL
	down.Close()

	ownPEM, _, _ := newSelfSignedCA(t, "Omega Alpha CA")
	r := newRegistry(t, spiffeid.RequireTrustDomainFromString("omega.alpha"), ownPEM, []federation.PeerConfig{{
		TrustDomain:        td,
		URL:                downURL,
		FallbackURLs:       []string{rogue.URL, good.URL},
		Profile:            federation.ProfileHTTPSSPIFFE,
		EndpointSPIFFEID:   id.String(),
		EndpointBundleFile: writeTemp(t, "beta-seed.pem", caPEM),
	}}, time.Minute)
	r.PollForTest(t.Context(), td)
	if h := health(t, r, td); h.Endpoint != good.URL {
		t.Fatalf("bundle came from %q, want the verified endpoint %q", h.Endpoint, good.URL)
	}
	if got := metricValue(t, metrics.FederationFetches.WithLabelValues(td, rogue.URL, "error")); got != 1 {
		t.Errorf("fetch errors on the rogue endpoint = %v, want 1", got)
	}
}
