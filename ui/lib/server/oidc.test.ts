import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { AuthConfig } from "./config.ts";
import { checkIDToken, checkReauth, checkSameLogin, type LoginClaims } from "./oidc.ts";

const cfg = { issuer: "https://idp.example", clientId: "omega-ui" } as AuthConfig;
const now = () => Math.floor(Date.now() / 1000);

// The UI does not check the ID token's signature (omega does), so an
// unsigned token is enough here.
const idToken = (claims: Record<string, unknown>) => {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  return `${enc({ alg: "ES256" })}.${enc({ iss: cfg.issuer, aud: "omega-ui", sub: "alice", exp: now() + 300, ...claims })}.sig`;
};

describe("checkIDToken", () => {
  const cases: [string, Record<string, unknown>, string | undefined, RegExp | null][] = [
    ["a good login", { nonce: "n1" }, "n1", null],
    ["another issuer", { iss: "https://evil.example" }, undefined, /iss/],
    ["another client", { aud: ["other"] }, undefined, /not for this client/],
    ["expired", { exp: now() - 1 }, undefined, /expired/],
    ["the wrong nonce", { nonce: "n2" }, "n1", /nonce/],
  ];
  for (const [name, claims, nonce, err] of cases) {
    it(name, () => {
      const run = () => checkIDToken(cfg, idToken(claims), nonce);
      if (err) assert.throws(run, err);
      else assert.doesNotThrow(run);
    });
  }
});

describe("checkReauth", () => {
  const started = Date.now();
  const s = Math.floor(started / 1000);
  const cases: [string, number | undefined, RegExp | null][] = [
    ["signed in after the login started", s + 5, null],
    ["within the clock skew", s - 30, null],
    ["no auth_time", undefined, /no auth_time/],
    ["an IdP session from before", s - 3600, /did not sign the person in again/],
  ];
  for (const [name, authTime, err] of cases) {
    it(name, () => {
      const claims = checkIDToken(
        cfg,
        idToken(authTime === undefined ? {} : { auth_time: authTime }),
      );
      const run = () => checkReauth(claims, started);
      if (err) assert.throws(run, err);
      else assert.doesNotThrow(run);
    });
  }
});

describe("checkIDToken leniency", () => {
  it("treats a malformed auth_time or azp as absent", () => {
    const c = checkIDToken(cfg, idToken({ auth_time: "yesterday", azp: 7 }));
    assert.equal(c.auth_time, undefined);
    assert.equal(c.azp, undefined);
  });
});

describe("checkSameLogin", () => {
  const login: LoginClaims = {
    sub: "alice",
    aud: "omega-ui",
    azp: "omega-ui",
    auth_time: 1000,
    nonce: "n1",
  };
  const cases: [string, Record<string, unknown>, RegExp | null][] = [
    ["the same person and login", { azp: "omega-ui", auth_time: 1000 }, null],
    ["aud as a one-element array", { aud: ["omega-ui"] }, null],
    ["no nonce (OIDC Core 12.2 SHOULD NOT)", {}, null],
    ["the login's nonce", { nonce: "n1" }, null],
    ["a later re-authentication at the IdP", { auth_time: 2000 }, null],
    ["another person", { sub: "mallory" }, /another person/],
    ["another audience set", { aud: ["omega-ui", "other"] }, /aud/],
    ["another azp", { azp: "other" }, /azp/],
    ["an auth_time before the login's", { auth_time: 500 }, /auth_time/],
    ["another nonce", { nonce: "n2" }, /nonce/],
  ];
  for (const [name, claims, err] of cases) {
    it(name, () => {
      const run = () => checkSameLogin(checkIDToken(cfg, idToken(claims)), login);
      if (err) assert.throws(run, err);
      else assert.doesNotThrow(run);
    });
  }
});
