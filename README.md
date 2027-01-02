<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/omega.png" alt="omega" width="150" align="right">
<!-- /site:skip -->

# Omega

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/dyokto/omega/badge)](https://scorecard.dev/viewer/?uri=github.com/dyokto/omega)
[![CodeQL](https://github.com/dyokto/omega/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/dyokto/omega/actions/workflows/codeql.yml)

Omega is a workload identity and authorization server in one binary. It issues SPIFFE identities or takes them from SPIRE, answers OpenID AuthZEN 1.0 requests about them with Cedar policies, and records every decision in a hash-chained audit log. Services, people and AI agents go through the same policies and the same log.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="An AuthZEN evaluation asks whether spiffe://omega.local/media/web may read doc-1, and the node agent's local PDP allows it under the file policy. A root admin stores a Cedar forbid with omega policy apply; on its next sync the agent denies the same request and names api/block-media-web::policy0 as the reason" src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> Omega is pre-alpha. Do not use it in production; we know of no production deployment. Breaking changes bump the minor version and are listed in [CHANGELOG.md](CHANGELOG.md).

## Try it

Needs Go 1.27.5 or later and `curl`. Build the binary, start the control plane with the example policy (any workload in the domain `media` may read), create that domain, and ask whether a workload in it may read a document:

```sh
git clone https://github.com/dyokto/omega
cd omega
make build
bin/omega server --data-dir "$(mktemp -d)" --policy-dir examples/local-pdp/policies &
curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/healthz
curl -sS -X POST http://127.0.0.1:8080/v1/domains \
  -H 'Content-Type: application/json' -d '{"name":"media"}'
curl -sS -X POST http://127.0.0.1:8080/access/v1/evaluation \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/media/web"},"action":{"name":"read"},"resource":{"type":"Doc","id":"news-1"}}'
# {"decision":true,"context":{"reasons":["media-may-read"]},"reasons":["media-may-read"]}
```

Stop the server with `kill %1`. Without `--require-auth`, as here, anyone who can reach the port can get an SVID for any identity.

Starting with the release after v0.19.1, each [release](https://github.com/dyokto/omega/releases) also has signed archives of the binary for Linux and macOS (amd64 and arm64), so Go is not needed.

The [quick start](docs/quickstart.md) explains each step, issues an X.509-SVID, and covers the release archives, the container image, Docker Compose, the Helm chart and how to verify a release. Docs site: <https://dyokto.github.io/omega/>.

## What it does

| Area | What you get | Docs |
| --- | --- | --- |
| Identity | X.509-SVID and JWT-SVID over the SPIFFE Workload API, from the built-in CA, Vault PKI, step-ca, AWS Private CA, Google Cloud CAS or Azure Key Vault, or consumed from an upstream SPIRE / Istio trust domain (`--identity-source=spire-upstream`) | [conformance-spiffe.md](docs/conformance-spiffe.md) |
| Attestation | X.509-SVIDs for Kubernetes ServiceAccount tokens, [EC2 instance identity documents](docs/attest-aws-iid.md) and [Azure managed identities](docs/attest-azure-msi.md) | [openapi.yaml](api/openapi.yaml) |
| Authorization | AuthZEN 1.0 PDP with Cedar policies | [conformance-authzen.md](docs/conformance-authzen.md) |
| Policies | Cedar policies from `--policy-dir` files, or stored in the control plane through `/v1/policies` (`omega policy apply`) with ETags and an audit row per change, reaching every replica and node agent | [policies.md](docs/policies.md) |
| Domains | A tree of namespaces (`media` → `media.news`) whose admins run their own subtree; policies use `principal in Domain::"media"` | [domains.md](docs/domains.md) |
| Groups | Groups owned by a domain, with memberships that can expire; policies use `principal in Group::"media:oncall"` | [groups.md](docs/groups.md) |
| People | OIDC IdP federation, and users and groups pushed from an identity provider over SCIM 2.0 | [scim.md](docs/scim.md) |
| AI agents | RFC 8693 token exchange and the ID-JAG grant on `POST /oauth2/token`, issuing RFC 9068 access tokens with the person in `sub` and the agents in nested `act`, optionally DPoP-bound | [id-jag.md](docs/id-jag.md) |
| Agent enrolment | Single-use join tokens (`omega join-token create`) that an agent on a machine with no platform identity redeems for its own SVID, then renews | [join-token.md](docs/join-token.md) |
| Local decisions | The node agent decides from a synced copy of the policy, keeps working through a control-plane outage for a bounded time, and records every decision centrally | [local-pdp.md](docs/local-pdp.md) |
| Federation | SPIFFE trust bundle exchange (`--federate-with`) | [conformance-spiffe.md](docs/conformance-spiffe.md) |
| Observability | Prometheus metrics at `/metrics`, with an example Grafana dashboard | [observability.md](docs/observability.md) |
| Audit | Hash-chained log with webhook and OTLP forwarding, checked with `omega audit verify` | [audit.md](docs/audit.md) |
| Dashboard | An admin UI in Next.js | [ui](ui/README.md) |
| Kubernetes | Helm chart, `OmegaDomain` CRD, and a cert-manager `Issuer` / `ClusterIssuer` | [charts/omega](charts/omega/README.md) |

If you already run SPIRE, [examples/spire-authz](examples/spire-authz/) keeps it as the issuer and adds Omega for authorization and audit.

The binary runs every role: `omega server`, `omega agent`, `omega operator`, and the CLI (`omega domain`, `omega group`, `omega policy`, `omega svid`, `omega ca`, `omega audit`). The server can also run as two: `omega server identity` for issuance and `omega server policy` for decisions ([server-roles.md](docs/server-roles.md)).

## Architecture

```text
+----------------------+        +----------------------+
|  omega server        |  HTTP  |  omega agent         |    workload
|  (control plane)     |<------>|  - Workload API      |<--- (uds, SVIDs)
|  - SQLite / Postgres |        |  - local PDP         |<--- PEP (AuthZEN)
|  - CA + SVID issuer  |        |    (optional)        |
|  - AuthZEN PDP       |        +----------------------+
|  - domains, groups,  |
|    SCIM              |
|  - federation        |
|  - audit log         |
+----------------------+
```

## Documentation

- [docs/scope.md](docs/scope.md): what ships today
- [docs/non-goals.md](docs/non-goals.md): what Omega does not do, and what to use instead
- [docs/threat-model.md](docs/threat-model.md): what it protects against and what the defaults leave open
- [docs/standards.md](docs/standards.md): the specifications it implements, and clients
- [api/openapi.yaml](api/openapi.yaml): every HTTP endpoint
- [docs/design-philosophy.md](docs/design-philosophy.md) and [docs/adr/](docs/adr/): where a feature belongs, and past design decisions
- [ROADMAP.md](ROADMAP.md) and [CONTRIBUTING.md](CONTRIBUTING.md)

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
