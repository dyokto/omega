/**
 * Server-only OpenID Connect relying party: the authorization code flow
 * with PKCE (RFC 7636, S256) and the refresh_token grant.
 *
 * A refresh response may carry a new refresh token, which replaces the
 * old one (RFC 6749 section 6, rotation per RFC 9700 section 4.14.2),
 * and a new ID token, which must name the person and the login the
 * session started with (OIDC Core 12.2).
 *
 * The ID token comes straight from the token endpoint over TLS, so its
 * signature is not checked here (OIDC Core 3.1.3.7, item 6): omega
 * checks it against the IdP's JWKS when the UI exchanges the token at
 * POST /v1/oidc/exchange. This module checks what omega does not: the
 * nonce that binds the token to this login.
 */

import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import type { AuthConfig } from "./config";

const Discovery = z.object({
  issuer: z.string(),
  authorization_endpoint: z.string().url(),
  token_endpoint: z.string().url(),
  claims_supported: z.array(z.string()).optional().catch(undefined),
});
type Discovery = z.infer<typeof Discovery>;

// A refresh response may leave out the ID token (OIDC Core 12.2).
const TokenResponse = z.object({
  id_token: z.string().min(1).optional(),
  refresh_token: z.string().optional(),
});
export type Tokens = z.infer<typeof TokenResponse>;

const IDClaims = z.object({
  iss: z.string(),
  aud: z.union([z.string(), z.array(z.string())]),
  exp: z.number(),
  iat: z.number().optional().catch(undefined),
  sub: z.string(),
  nonce: z.string().optional(),
  // Read only when well-formed, so a malformed one is treated as absent.
  auth_time: z.number().optional().catch(undefined),
  azp: z.string().optional().catch(undefined),
  name: z.string().optional(),
  preferred_username: z.string().optional(),
  email: z.string().optional(),
});
export type IDClaims = z.infer<typeof IDClaims>;

export const random = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const pkceChallenge = (verifier: string) =>
  createHash("sha256").update(verifier).digest("base64url");

let discovered: { issuer: string; doc: Discovery; at: number } | undefined;
// A failed discovery is remembered briefly, so signed-out pages polling
// the session do not turn into a request to the IdP each.
let discoveryFailed: { issuer: string; err: Error; at: number } | undefined;
const DISCOVERY_FAILURE_TTL_MS = 10_000;

async function discover(cfg: AuthConfig): Promise<Discovery> {
  if (discovered?.issuer === cfg.issuer && Date.now() - discovered.at < 5 * 60_000) {
    return discovered.doc;
  }
  if (
    discoveryFailed?.issuer === cfg.issuer &&
    Date.now() - discoveryFailed.at < DISCOVERY_FAILURE_TTL_MS
  ) {
    throw discoveryFailed.err;
  }
  try {
    return await fetchDiscovery(cfg);
  } catch (err) {
    discoveryFailed = { issuer: cfg.issuer, err: err as Error, at: Date.now() };
    throw err;
  }
}

async function fetchDiscovery(cfg: AuthConfig): Promise<Discovery> {
  const res = await fetch(`${cfg.issuer}/.well-known/openid-configuration`, {
    cache: "no-store",
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`OIDC discovery answered ${res.status}`);
  const doc = Discovery.parse(await res.json());
  if (doc.issuer.replace(/\/+$/, "") !== cfg.issuer) {
    throw new Error(`OIDC discovery names issuer ${doc.issuer}, not ${cfg.issuer}`);
  }
  // An https issuer must not send the browser, the code or the client
  // secret over plain HTTP.
  if (cfg.issuer.startsWith("https:")) {
    for (const [name, url] of [
      ["authorization", doc.authorization_endpoint],
      ["token", doc.token_endpoint],
    ]) {
      if (!url.startsWith("https:")) {
        throw new Error(`OIDC discovery names a ${name} endpoint that is not https://`);
      }
    }
  }
  discovered = { issuer: cfg.issuer, doc, at: Date.now() };
  discoveryFailed = undefined;
  return doc;
}

/**
 * reauthSupported says whether the IdP's discovery lists auth_time in
 * claims_supported (Discovery 1.0 section 3), so a sign-in with
 * prompt=login can be checked to have happened.
 */
export async function reauthSupported(cfg: AuthConfig): Promise<boolean> {
  try {
    return (await discover(cfg)).claims_supported?.includes("auth_time") ?? false;
  } catch {
    return false;
  }
}

export const redirectURI = (cfg: AuthConfig) => new URL("/api/auth/callback", cfg.uiUrl).href;

export async function authorizeURL(
  cfg: AuthConfig,
  p: { state: string; nonce: string; verifier: string; reauth?: boolean },
): Promise<string> {
  const doc = await discover(cfg);
  const url = new URL(doc.authorization_endpoint);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: cfg.clientId,
    redirect_uri: redirectURI(cfg),
    scope: cfg.scopes,
    state: p.state,
    nonce: p.nonce,
    code_challenge: pkceChallenge(p.verifier),
    code_challenge_method: "S256",
  });
  if (p.reauth) {
    // OIDC Core 3.1.2.1: prompt=login asks the IdP to sign the person in
    // again instead of reusing its own session. max_age=0 asks the same
    // and makes auth_time required, so the callback can check it did.
    params.set("prompt", "login");
    params.set("max_age", "0");
  }
  url.search = params.toString();
  return url.href;
}

/**
 * TokenError is a token endpoint's error response (RFC 6749 section
 * 5.2): a 400 or 401 with an error code. It means the IdP refused the
 * grant, unlike a 5xx or a failed connection.
 */
export class TokenError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function tokenRequest(cfg: AuthConfig, form: Record<string, string>): Promise<Tokens> {
  const doc = await discover(cfg);
  const body = new URLSearchParams(form);
  const headers: Record<string, string> = {
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json",
  };
  if (cfg.clientSecret) {
    // client_secret_basic (RFC 6749 2.3.1): both parts form-encoded.
    const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, "+");
    headers.authorization = `Basic ${Buffer.from(`${enc(cfg.clientId)}:${enc(cfg.clientSecret)}`).toString("base64")}`;
  } else {
    body.set("client_id", cfg.clientId);
  }
  const res = await fetch(doc.token_endpoint, {
    method: "POST",
    headers,
    body,
    cache: "no-store",
    redirect: "error",
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = (json as { error?: unknown }).error;
    const msg = `token endpoint answered ${res.status}${typeof err === "string" ? ` (${err})` : ""}`;
    if (res.status === 400 || res.status === 401) throw new TokenError(msg, res.status);
    throw new Error(msg);
  }
  return TokenResponse.parse(json);
}

const withIDToken = (t: Tokens, grant: string) => {
  // Asking again would get the same answer, so treat it as a refusal.
  if (!t.id_token) throw new TokenError(`the IdP returned no ID token for the ${grant} grant`, 200);
  return { ...t, id_token: t.id_token };
};

export const redeemCode = async (cfg: AuthConfig, code: string, verifier: string) =>
  withIDToken(
    await tokenRequest(cfg, {
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectURI(cfg),
      code_verifier: verifier,
    }),
    "authorization_code",
  );

// omega renews the person's JWT-SVID only from an ID token, so a
// refresh without one cannot renew it.
export const refresh = async (cfg: AuthConfig, refreshToken: string) =>
  withIDToken(
    await tokenRequest(cfg, { grant_type: "refresh_token", refresh_token: refreshToken }),
    "refresh_token",
  );

/**
 * checkIDToken reads the ID token's claims and checks the issuer, the
 * audience, the expiry and, on a login, the nonce.
 */
export function checkIDToken(cfg: AuthConfig, idToken: string, nonce?: string): IDClaims {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("the ID token is not a JWS");
  const claims = IDClaims.parse(JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")));
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss.replace(/\/+$/, "") !== cfg.issuer)
    throw new Error("the ID token's iss is not the issuer");
  if (!aud.includes(cfg.clientId)) throw new Error("the ID token is not for this client");
  if (claims.exp * 1000 <= Date.now()) throw new Error("the ID token has expired");
  if (nonce !== undefined && claims.nonce !== nonce)
    throw new Error("the ID token's nonce does not match the login");
  return claims;
}

/** Rounding slack, in seconds, for the auth_time checks. */
const AUTH_TIME_SLACK_S = 5;

/**
 * checkReauth checks that the IdP signed the person in during a login
 * that asked for it with max_age=0 (startedAt in ms): auth_time must be
 * present (OIDC Core 3.1.2.1) and fall within the login.
 *
 * With iat, both ends are on the IdP's clock: auth_time must be no
 * earlier than iat minus how long the login has taken here, and not
 * after iat, so the clocks of the IdP and the UI need not agree.
 * Without iat it falls back to the login's start on the UI's clock.
 */
export function checkReauth(claims: IDClaims, startedAt: number, now = Date.now()) {
  const authTime = claims.auth_time;
  if (authTime === undefined) {
    throw new Error("the IdP did not say when it signed the person in (no auth_time)");
  }
  const elapsed = Math.ceil(Math.max(0, now - startedAt) / 1000);
  const earliest = claims.iat !== undefined ? claims.iat - elapsed : Math.floor(startedAt / 1000);
  if (authTime < earliest - AUTH_TIME_SLACK_S) {
    throw new Error("the IdP did not sign the person in again");
  }
  if (claims.iat !== undefined && authTime > claims.iat + AUTH_TIME_SLACK_S) {
    throw new Error("the ID token's auth_time is after its iat");
  }
}

/** The claims of the login's ID token a refreshed one must repeat. */
export type LoginClaims = Pick<IDClaims, "sub" | "aud" | "azp" | "auth_time" | "nonce">;

const sameAud = (a: IDClaims["aud"], b: IDClaims["aud"]) => {
  const x = [a].flat().sort();
  const y = [b].flat().sort();
  return x.length === y.length && x.every((v, i) => v === y[i]);
};

// A claim only one of the two tokens carries is not compared.
const differs = <T>(a: T | undefined, b: T | undefined) =>
  a !== undefined && b !== undefined && a !== b;

/**
 * checkSameLogin checks the claims of an ID token from a refresh,
 * already checked with checkIDToken, against the login's (OIDC Core
 * 12.2): the same sub and aud, the same azp where both carry one, and
 * no nonce or the login's. auth_time may not go back; it may move
 * forward, because IdPs such as Keycloak record a later
 * re-authentication in the same IdP session.
 */
export function checkSameLogin(claims: IDClaims, login: LoginClaims) {
  if (claims.sub !== login.sub) throw new Error("the refreshed ID token names another person");
  if (!sameAud(claims.aud, login.aud)) {
    throw new Error("the refreshed ID token's aud differs from the login's");
  }
  if (differs(claims.azp, login.azp)) {
    throw new Error("the refreshed ID token's azp differs from the login's");
  }
  if (
    claims.auth_time !== undefined &&
    login.auth_time !== undefined &&
    claims.auth_time < login.auth_time
  ) {
    throw new Error("the refreshed ID token's auth_time is before the login's");
  }
  if (claims.nonce !== undefined && claims.nonce !== login.nonce) {
    throw new Error("the refreshed ID token's nonce is not the login's");
  }
}
