import test from "node:test";
import assert from "node:assert/strict";
import { fetchForBrowser } from "./browserEgress.js";

const req = (over: Partial<Parameters<typeof fetchForBrowser>[0]> = {}) => ({
  url: "https://example.com/",
  method: "GET",
  headers: {},
  body: null,
  ...over,
});

test("fetchForBrowser aborts non-http schemes without fetching", async () => {
  let called = false;
  const fake = (async () => { called = true; return new Response(""); }) as any;
  for (const url of ["file:///etc/passwd", "ftp://example.com/", "gopher://x/", "not a url"]) {
    assert.equal(await fetchForBrowser(req({ url }), fake), null);
  }
  assert.equal(called, false);
});

test("fetchForBrowser aborts when the SSRF-safe fetch refuses the address", async () => {
  const refusing = (async () => {
    throw Object.assign(new Error("Refusing to connect"), { code: "ESSRFBLOCKED" });
  }) as any;
  assert.equal(await fetchForBrowser(req({ url: "http://169.254.169.254.nip.io/latest/meta-data/" }), refusing), null);
});

test("fetchForBrowser never follows redirects itself, so each hop is re-checked", async () => {
  let seen: any;
  const fake = (async (_u: string, opts: any) => {
    seen = opts;
    return new Response(null, { status: 302, headers: { location: "http://10.0.0.1/" } });
  }) as any;
  const res = await fetchForBrowser(req(), fake);
  assert.equal(seen.redirect, "manual");
  assert.equal(res?.status, 302);
  assert.equal(res?.headers.location, "http://10.0.0.1/");
});

test("fetchForBrowser strips hop-by-hop request headers and stale response encodings", async () => {
  let sent: Record<string, string> = {};
  const fake = (async (_u: string, opts: any) => {
    sent = opts.headers;
    const h = new Headers({ "content-type": "text/html", "content-encoding": "gzip", "content-length": "5" });
    h.append("set-cookie", "a=1");
    h.append("set-cookie", "b=2");
    return new Response("hello", { status: 200, headers: h });
  }) as any;
  const res = await fetchForBrowser(
    req({ headers: { Host: "evil", Connection: "close", ":authority": "x", "User-Agent": "ua", Cookie: "s=1" } }),
    fake,
  );
  assert.deepEqual(sent, { "user-agent": "ua", cookie: "s=1" });
  assert.equal(res?.body.toString(), "hello");
  assert.equal(res?.headers["content-encoding"], undefined);
  assert.equal(res?.headers["content-length"], undefined);
  assert.equal(res?.headers["set-cookie"], "a=1\nb=2");
});

test("fetchForBrowser refuses oversized bodies", async () => {
  const fake = (async () =>
    new Response("x", { headers: { "content-length": String(50 * 1024 * 1024) } })) as any;
  assert.equal(await fetchForBrowser(req(), fake), null);
});

test("fetchForBrowser drops the body on GET/HEAD and forwards it otherwise", async () => {
  const bodies: any[] = [];
  const fake = (async (_u: string, opts: any) => { bodies.push(opts.body); return new Response(""); }) as any;
  await fetchForBrowser(req({ method: "GET", body: Buffer.from("x") }), fake);
  await fetchForBrowser(req({ method: "POST", body: Buffer.from("y") }), fake);
  assert.equal(bodies[0], undefined);
  assert.equal(String(bodies[1]), "y");
});
