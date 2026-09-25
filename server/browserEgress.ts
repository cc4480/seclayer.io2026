import { guardedFetch } from "./ssrf.js";

// Every headless-browser network request is proxied through guardedFetch, so
// Chromium never opens a connection of its own. A hostname-only check is not
// enough in a browser: `169.254.169.254.nip.io`, an attacker's A record
// pointing at 10.x, or a DNS-rebinding answer all pass a string test, and
// Playwright's route handler does not see redirect hops. guardedFetch resolves
// DNS itself and refuses any internal address at connect time (the same
// dispatcher the rest of the scanner uses). Redirects are returned to the
// browser unfollowed, so each hop comes back through this handler and is
// validated on its own.

const MAX_BODY_BYTES = 10 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;

// Hop-by-hop and length headers: undici sets these itself, and forwarding a
// stale value would corrupt the proxied exchange.
const DROP_REQUEST_HEADERS = new Set([
  "host", "connection", "content-length", "transfer-encoding", "keep-alive",
  "upgrade", "proxy-connection", "proxy-authorization", "te", "trailer",
]);
// fetch() already decoded the body, so the original encoding/length no longer
// describe what we hand back to the browser.
const DROP_RESPONSE_HEADERS = new Set([
  "content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive",
]);

export interface EgressRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: Buffer | null;
}

export interface EgressResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

// Performs one browser request through the SSRF-safe fetch. Returns null when
// the request must be aborted (non-http scheme, blocked address, network
// error, oversized body). Exported for tests.
export async function fetchForBrowser(
  req: EgressRequest,
  fetchImpl: typeof guardedFetch = guardedFetch,
): Promise<EgressResponse | null> {
  let u: URL;
  try {
    u = new URL(req.url);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (key.startsWith(":") || DROP_REQUEST_HEADERS.has(key)) continue;
    headers[key] = v;
  }

  try {
    const method = req.method.toUpperCase();
    const res = await fetchImpl(u.toString(), {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : req.body ?? undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });

    const declared = Number(res.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return null;
    const body = Buffer.from(await res.arrayBuffer());
    if (body.length > MAX_BODY_BYTES) return null;

    const out: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      if (!DROP_RESPONSE_HEADERS.has(key) && key !== "set-cookie") out[key] = value;
    });
    // Playwright takes multiple Set-Cookie values newline-separated.
    const cookies = res.headers.getSetCookie?.() ?? [];
    if (cookies.length) out["set-cookie"] = cookies.join("\n");

    return { status: res.status, headers: out, body };
  } catch {
    return null;
  }
}

// Installs the proxy on a Playwright page. Callers should also create the
// context with serviceWorkers: "block" — service-worker traffic bypasses
// page.route. WebSockets are refused outright; no scanner feature needs them.
export async function installEgressGuard(page: any): Promise<void> {
  await page.route("**/*", async (route: any) => {
    const r = route.request();
    let headers: Record<string, string> = {};
    try {
      headers = await r.allHeaders();
    } catch {
      headers = r.headers();
    }
    const res = await fetchForBrowser({
      url: r.url(),
      method: r.method(),
      headers,
      body: r.postDataBuffer(),
    });
    if (!res) return route.abort().catch(() => {});
    return route.fulfill(res).catch(() => {});
  });
  if (typeof page.routeWebSocket === "function") {
    await page.routeWebSocket(/.*/, (ws: any) => ws.close());
  }
}
