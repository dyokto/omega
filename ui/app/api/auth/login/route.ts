import { type NextRequest, NextResponse } from "next/server";
import { authState } from "@/lib/server/config";
import { authorizeURL, reauthSupported } from "@/lib/server/oidc";
import { cookieOptions, LOGIN_COOKIE, startLogin } from "@/lib/server/session";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

// safeReturnTo keeps the post-login redirect on this UI: a path, never
// another origin. It resolves the path as the callback will: the URL
// parser drops tabs and newlines, so "/\t/evil.example" becomes
// "//evil.example".
function safeReturnTo(raw: string | null): string {
  if (!raw?.startsWith("/")) return "/";
  const base = "http://ui.invalid";
  const url = new URL(raw, base);
  if (url.origin !== base) return "/";
  return url.pathname + url.search + url.hash;
}

// GET /api/auth/login starts the authorization code flow with PKCE. The
// state is bound to this browser by a short-lived cookie, so a login
// another site starts cannot be completed in this browser. With
// prompt=login the IdP is asked to sign the person in again rather than
// reuse its own session, to switch person or after a suspected misuse.
export async function GET(req: NextRequest) {
  const auth = authState();
  if (auth.kind !== "on") {
    return NextResponse.json(
      { error: auth.kind === "off" ? "sign-in is not configured" : auth.error },
      { status: 404 },
    );
  }
  const q = req.nextUrl.searchParams;
  if (q.get("prompt") === "login" && !(await reauthSupported(auth.config))) {
    return NextResponse.json(
      {
        error:
          "the IdP does not list auth_time in claims_supported, so a forced sign-in cannot be checked",
      },
      { status: 400 },
    );
  }
  const { login, cookie } = startLogin(
    auth.config,
    safeReturnTo(q.get("return_to")),
    q.get("prompt") === "login",
  );
  let location: string;
  try {
    location = await authorizeURL(auth.config, {
      ...login,
      reauth: login.reauthSince !== undefined,
    });
  } catch (err) {
    return NextResponse.json(
      { error: `cannot reach the IdP: ${(err as Error).message}` },
      { status: 502 },
    );
  }
  const res = NextResponse.redirect(location, 302);
  res.cookies.set(LOGIN_COOKIE, cookie, cookieOptions(600));
  res.headers.set("cache-control", "no-store");
  return res;
}
