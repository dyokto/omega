# Omega UI

Admin dashboard for the Omega control plane. Read-only, except that a
signed-in `--domain-root-admin` can manage stored Cedar policies.
Next.js 15 (App Router) + Tailwind CSS v4 + shadcn-style primitives,
hand-tuned to the Linear/Vercel design language. Lives in its own tree
on purpose - Omega's "one binary" promise applies to `server` / `agent` /
CLI, not the UI.

## Run locally

```bash
# 1. start the control plane (in the repo root)
make run-server

# 2. in another shell, the UI
cd ui
pnpm install
pnpm dev
# -> http://localhost:3000
```

The UI talks to the control plane through its server-side proxy at
`/api/omega/*` → `OMEGA_API` (default `http://127.0.0.1:8080`). Set
`OMEGA_API` in `ui/.env.local` to point elsewhere. The proxy forwards
only the calls the pages make and answers `404` for any other path.

## Stack

| Layer       | Choice                              |
| ----------- | ----------------------------------- |
| Framework   | Next.js 15 (App Router, Turbopack)  |
| Styling     | Tailwind CSS v4 + CSS-first config  |
| Primitives  | Radix UI + cmdk + lucide-react      |
| Data        | @tanstack/react-query               |
| Validation  | zod                                 |
| Type system | TypeScript strict                   |
| Lint/format | Biome                               |
| Fonts       | Geist Sans + Geist Mono (OFL)       |

## Pages

| Route       | Surface                                              |
| ----------- | ---------------------------------------------------- |
| `/`         | Overview: counts, audit head, demo `curl`            |
| `/domains`  | SPIFFE namespace list                                |
| `/svid`     | Recent X.509 / JWT SVIDs (audit-derived)             |
| `/policy`   | AuthZEN evaluations (audit-derived)                  |
| `/policies` | Cedar policies: list, text, validate; with sign-in, create, edit, delete |
| `/audit`    | Full chain + verify badge                            |
| `/bundle`   | Download X.509 / JWKS bundles                        |

## Keyboard

- `⌘K` / `Ctrl+K` - command palette
- `g h` `g d` `g s` `g p` `g c` `g a` `g b` - jump to page

## Design rules

The UI is built against a 10-rule AI-slop avoidance list. Short
version:

- One accent color, no gradients, no `rounded-2xl shadow-md` cards.
- Geist Sans + Geist Mono. Inter is forbidden.
- Mono for SPIFFE IDs / hashes / kids - never truncated.
- Empty states show the next CLI command, not a button.
- No emoji. No "Welcome back!" copy.

## Status

Read-only, except the Policies pages for a signed-in person. Mutation flows for domains and SVIDs are a planned follow-up.

## Sign-in and policy writes

Without sign-in configured the UI never writes: the `/api/omega/*` proxy calls the control plane as the UI itself, and the Policies pages say how to enable writes. With it, a person signs in through the OIDC IdP the control plane federates with, and the UI acts for them on the policy API ([ADR 0023](../docs/adr/0023-ui-proxy-acts-for-signed-in-people.md)):

1. `/api/auth/login` starts the authorization code flow with PKCE, and `/api/auth/callback` redeems the code, checks the ID token's nonce and exchanges the ID token at `POST /v1/oidc/exchange` for the person's JWT-SVID. "Another account" (`/api/auth/login?prompt=login`) sends `prompt=login` and `max_age=0`, so the IdP signs the person in again instead of reusing its own session (OIDC Core 3.1.2.1), and the callback refuses an ID token whose `auth_time` is missing, older than the sign-in, or later than its `iat`. With `iat`, both times are on the IdP's clock, so the UI and IdP clocks need not agree. Use it to switch person after a sign-out, or when a session at the IdP may not be the person's own. It is offered only when the IdP's discovery document lists `auth_time` in `claims_supported`, since otherwise the check cannot be made.
2. The session lives in the UI server's memory. The browser holds only a random id in the `__Host-omega-session` cookie (`httpOnly`, `Secure`, `SameSite=Lax`); no token reaches it.
3. On `/v1/policies` the proxy presents the person's JWT-SVID in the `Omega-User-Token` header, next to the UI's own X.509-SVID. The control plane authorizes and audits the request as the person, with the UI as `via`. Every other route is called as the UI itself.
4. A state-changing request must come from `OMEGA_UI_URL`'s origin and, from a signed-in browser, carry the session's CSRF token, which the page reads from `/api/auth/session`.
5. A minute before the person's JWT-SVID expires, the UI renews it through the IdP's refresh token. A refreshed ID token must have the login's `sub` and `aud`, its `azp` and `nonce` where both carry them, and an `auth_time` no earlier than the login's (OIDC Core 12.2; a later one is accepted because IdPs such as Keycloak record a re-authentication in the same IdP session). When the IdP returns a new refresh token, it replaces the old one, so the IdP can rotate refresh tokens (RFC 9700 §4.14.2); turn rotation on there. A refresh response without an ID token cannot renew the person's JWT-SVID. When the IdP refuses the refresh grant (400 or 401) or omega refuses the renewed ID token (4xx), the refresh token is dropped; when either is unavailable, the UI waits 30 seconds before it tries again. The session ends at sign-out, when renewal fails, when a refreshed ID token does not match the login, or after `OMEGA_UI_SESSION_MAX_AGE`.

Sessions are in memory, so run one UI replica (or sticky sessions), and a restart signs everyone out. Set the same `OMEGA_UI_LOGIN_SECRET` on every replica so a sign-in finishes wherever its callback lands.

| Variable | Required | Meaning |
| --- | --- | --- |
| `OMEGA_API` | no | Control plane URL (default `http://127.0.0.1:8080`); `https://` with sign-in |
| `OMEGA_API_CA` | no | PEM CA bundle that verifies the control plane's certificate |
| `OMEGA_API_CLIENT_CERT` | with sign-in | The UI's X.509-SVID (PEM), listed on the server with `--ui-proxy`; re-read when it changes |
| `OMEGA_API_CLIENT_KEY` | with sign-in | Its private key (PEM) |
| `OMEGA_UI_OIDC_ISSUER` | turns sign-in on | The IdP's issuer URL (discovery at `/.well-known/openid-configuration`); `https://` outside `localhost` |
| `OMEGA_UI_OIDC_CLIENT_ID` | with sign-in | The UI's OIDC client id; also an audience of the server's `--oidc-idp` |
| `OMEGA_UI_OIDC_CLIENT_SECRET` | no | Client secret, sent with `client_secret_basic`; omit for a public client |
| `OMEGA_UI_OIDC_IDP` | with sign-in | The `name` of the server's `--oidc-idp` for this IdP |
| `OMEGA_UI_OIDC_SCOPES` | no | Default `openid profile email`; add `offline_access` if the IdP needs it for a refresh token |
| `OMEGA_UI_URL` | with sign-in | The UI's public origin; the redirect URI is `<OMEGA_UI_URL>/api/auth/callback`. `https://` outside `localhost` |
| `OMEGA_UI_TOKEN_AUDIENCE` | no | Default `omega-ui`; must equal the server's `--ui-proxy-audience` |
| `OMEGA_UI_TOKEN_TTL` | no | Seconds the person's JWT-SVID is requested for (default 900); the server caps it at the ID token's remaining life |
| `OMEGA_UI_SESSION_MAX_AGE` | no | Seconds a session lasts at most, renewals included (default 28800) |
| `OMEGA_UI_LOGIN_SECRET` | no | At least 32 random characters (`openssl rand -hex 32`); seals the cookie that carries a sign-in in progress (unset, each process makes its own key) |

When `OMEGA_UI_OIDC_ISSUER` is set but another required variable is not, the UI refuses to sign anyone in and stays read-only. Register `<OMEGA_UI_URL>/api/auth/callback` as the client's redirect URI at the IdP. The server needs `--require-auth`, the `--oidc-idp`, the person as a `--domain-root-admin` and the UI as a `--ui-proxy`; see [docs/policies.md](../docs/policies.md#from-the-web-ui). `examples/ui-auth` runs the whole flow against a mock IdP. `npm test` runs the unit tests of the ID token checks.
