# ADR 0025: Fail over between a federated peer's bundle endpoints

## Status

Accepted.

## Context

`--federate-with` names one bundle endpoint URL per peer trust domain.
A peer that runs its control plane in more than one region has one
bundle endpoint per region, all serving the same trust domain's bundle,
and Omega could only be pointed at one of them. When that region went
down, Omega kept serving the last bundle it had fetched, but nothing
told the operator, and the bundle stopped following the peer's
rotations until the region came back, however long that took.

The SPIFFE Federation specification does not describe several
endpoints for one trust domain. It configures a client with three
parameters, the endpoint URL, the endpoint profile and the trust domain
name (§5.1), and expects the client to poll at the bundle's
`spiffe_refresh_hint` (§4.1), to retry a failed poll at the next
polling interval rather than aggressively (§6.2), and to keep using the
stored bundle meanwhile: peers publish new keys 3-5 refresh hints ahead
of use precisely so that missed polls do not break cross-domain
authentication (§4.1, §6.2). It also prefers a stable endpoint URL
(§4.3), which a regional outage does not change.

## Decision

A `--federate-with` entry may repeat `url=`. The values are bundle
endpoints for the same trust domain, in the order they are tried.

- Each poll asks the endpoints in order and keeps the first bundle that
  verifies. Every poll starts again at the first endpoint, so the bundle
  returns to it as soon as it answers. Asking the next endpoint at once
  after one fails is not the retry §6.2 warns against: each endpoint is
  still asked at most once per polling interval.
- The endpoints share the entry's profile and endpoint parameters. Each
  is a §5.1 parameter set with the same trust domain and profile, and
  under `https_spiffe` the same endpoint SPIFFE ID, the rule §5.2.2.3
  already sets for a redirect to another host. One verifying client
  serves them all, so they must use the same scheme. An endpoint that
  fails verification is skipped like one that is down; failing over
  never relaxes authentication.
- When no endpoint answers, the bundle in service stays in service, as
  before. Once it is older than the peer's effective refresh interval
  (the refresh hint, capped by the 30s default and clamped to 10s-1h)
  the peer is stale. It is not dropped: dropping it would turn a peer's
  regional outage into a cross-domain authentication outage, which
  §4.1 and §6.2 are written to avoid.
- Health is reported in the audit chain and in metrics. Each switch to
  another endpoint, each peer turning stale with a bundle in service,
  and the recovery after that are recorded as `federation.peer` with
  the endpoints and the per-endpoint errors. Fetches per endpoint and
  result, the endpoint in use, the last success time and staleness are
  Prometheus metrics. Only transitions are audited, so a long outage
  adds two rows, not one per poll.

`spiffe_sequence` is not compared across endpoints. Omega numbers its
bundle per trust domain in its own database, so two regions with their
own databases number the same bundle differently, and a lower number
from another region does not mean an older bundle. The bundle most
recently retrieved is taken as current, which is what §4.2 asks when
the sequence cannot order two bundles.

Endpoint URLs carrying userinfo are now refused, as §5.2.1.1 and
§5.2.2.1 require; the URLs appear in metric labels and audit rows.

## Consequences

Easier:

- A peer served from several regions keeps feeding Omega rotations
  while one region is down, with no operator action.
- A peer that no endpoint has answered for a whole refresh interval is
  visible (`omega_federation_peer_stale`, a `federation.peer` row with
  decision `error`) instead of only in the log.

Harder:

- A down first endpoint costs every poll a failed request before the
  next endpoint is asked; with the 10s request timeout, a peer whose
  first endpoint hangs gets its bundle up to 10s later per poll.
- A region that lags behind serves an older bundle when it is the one
  answering. Peers publish keys ahead of use (§4.1), so the lag delays
  rotations and removals rather than breaking authentication.
- The endpoint label of the new metrics is one series per configured
  endpoint, bounded by the configuration.

New obligations:

- A per-endpoint setting (a different `endpoint_spiffe_id` per region,
  say) needs a new syntax; the shared parameters are deliberate, and
  changing that is a new decision.

## Scope fit

Rule 1 in [design-philosophy.md](../design-philosophy.md):
*"Does Omega produce or consume the wire format?"*

Yes: Omega consumes the SPIFFE bundle endpoint of each federated peer.
This makes that consumption survive a peer's regional outage and
reports its health; it adds no new wire format.
