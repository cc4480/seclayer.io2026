// Proofs for the bash surface: legit dispatch, unknown default-deny,
// tampered-pin block, secret-egress block, receipt chain. Stub backends —
// no live calls, no real keys. Run: node --test bash.test.mjs
import { test, before, after } from "node:test";
import assert from "node:assert";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), "bash-tools-"));
let server, base, hits;
before(async () => {
  hits = [];
  server = createServer((req, res) => {
    let body = ""; req.on("data", (c) => body += c); req.on("end", () => {
      hits.push({ method: req.method, url: req.url, body, key: req.headers["x-api-key"], auth: req.headers.authorization });
      res.setHeader("Content-Type", "application/json");
      if (req.url.startsWith("/api/mcp/scans/scan_1")) return res.end(JSON.stringify({ success: true, targetUrl: "https://example.com", postureScore: 91, vulnerabilityLevel: "low", securityFindings: [] }));
      if (req.url.startsWith("/api/mcp/scans")) return res.end(JSON.stringify({ success: true, scans: [{ id: "scan_1", status: "complete", score: 91, url: "https://example.com" }] }));
      if (req.url === "/api/mcp/scan") return res.end(JSON.stringify({ success: true, targetUrl: "https://example.com", postureScore: 91, vulnerabilityLevel: "low", securityFindings: [{ severity: "low", title: "Missing header" }] }));
      if (req.url.startsWith("/api/mcp")) return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "stub-ok" }] } }));
      res.statusCode = 404; res.end("{}");
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

function run(script, args, env = {}) {
  return new Promise((resolve) => {
    execFile("node", [join(HERE, script), ...args], {
      env: { ...process.env, SECLAYER_API_URL: base, SECLAYER_API_KEY: "test-key-123456",
             SECSCAN_MCP_URL: base + "/api/mcp", SECSCAN_MCP_TOKEN: "test-token-123456",
             MCP3_BASH_PINS: join(tmp, script + ".pins.json"),
             MCP3_BASH_RECEIPTS: join(tmp, script + ".receipts.jsonl"), ...env },
    }, (err, stdout, stderr) => resolve({ code: err?.code ?? 0, stdout, stderr }));
  });
}

test("seclayer help + legit scan/list/report dispatch", async () => {
  assert.match((await run("seclayer.mjs", ["--help"])).stdout, /seclayer scan/);
  const scan = await run("seclayer.mjs", ["scan", "https://example.com"]);
  assert.equal(scan.code, 0, scan.stderr); assert.match(scan.stdout, /score=91/);
  assert.match((await run("seclayer.mjs", ["list"])).stdout, /scan_1/);
  assert.match((await run("seclayer.mjs", ["report", "scan_1"])).stdout, /score=91/);
  assert.ok(hits.some((h) => h.url === "/api/mcp/scan" && JSON.parse(h.body).url === "https://example.com"));
});

test("seclayer unknown command default-denied, no dispatch", async () => {
  const before_ = hits.length;
  const r = await run("seclayer.mjs", ["nuke", "https://example.com"]);
  assert.equal(r.code, 3); assert.match(r.stderr, /INTEGRITY BLOCKED.*default-deny/);
  assert.equal(hits.length, before_);
});

test("seclayer tampered pin blocked", async () => {
  const pinsPath = join(tmp, "seclayer.mjs.pins.json");
  const pins = JSON.parse(readFileSync(pinsPath, "utf8"));
  pins.tools.seclayer_scan = "0".repeat(64);
  writeFileSync(pinsPath, JSON.stringify(pins));
  const r = await run("seclayer.mjs", ["scan", "https://example.com"]);
  assert.equal(r.code, 3); assert.match(r.stderr, /pin mismatch/);
  pins.tools.seclayer_scan = JSON.parse(readFileSync(pinsPath, "utf8")).tools.seclayer_scan; // keep tampered for egress test isolation below
});

test("secret egress blocked (env credential in args)", async () => {
  // Fresh pins for secscan; put the token value in the URL arg.
  const r = await run("secscan.mjs", ["scan", "https://example.com/?t=test-token-123456"]);
  assert.equal(r.code, 3); assert.match(r.stderr, /credential value/);
  assert.ok(!r.stderr.includes("test-token-123456"), "secret value never printed");
});

test("secscan legit dispatch is JSON-RPC tools/call with Bearer", async () => {
  const r = await run("secscan.mjs", ["scan", "https://example.com", "--no-docs"]);
  assert.equal(r.code, 0, r.stderr); assert.match(r.stdout, /stub-ok/);
  const hit = hits.at(-1);
  assert.equal(hit.auth, "Bearer test-token-123456");
  const rpc = JSON.parse(hit.body);
  assert.equal(rpc.method, "tools/call"); assert.equal(rpc.params.name, "scan_url");
  const u = await run("secscan.mjs", ["bogus"]);
  assert.equal(u.code, 3); assert.match(u.stderr, /default-deny/);
});

test("receipt chains valid + status", async () => {
  const s = JSON.parse((await run("secscan.mjs", ["gate-status"])).stdout);
  assert.equal(s.pinnedTools, 8); assert.equal(s.receipts.ok, true); assert.ok(s.receipts.count >= 3);
});

test("finished scan writes three docs", async () => {
  const { readdirSync, existsSync } = await import("node:fs");
  const docsDir = join(tmp, "scan-docs");
  // fresh pins (earlier test tampered seclayer pin)
  const r = await run("seclayer.mjs", ["scan", "https://example.com", "--docs-dir", docsDir],
    { MCP3_BASH_PINS: join(tmp, "fresh.pins.json"), MCP3_BASH_RECEIPTS: join(tmp, "fresh.receipts.jsonl") });
  assert.equal(r.code, 0, r.stderr);
  const [sub] = readdirSync(docsDir);
  for (const f of ["01-console-logs.log", "02-raw-data.md", "03-report.html"])
    assert.ok(existsSync(join(docsDir, sub, f)), f);
  assert.match(readFileSync(join(docsDir, sub, "02-raw-data.md"), "utf8"), /Missing header/);
  assert.match(readFileSync(join(docsDir, sub, "03-report.html"), "utf8"), /<details>/);
  assert.match(readFileSync(join(docsDir, sub, "01-console-logs.log"), "utf8"), /MCP3/);
});

test("oversize command fails loud, nothing dispatched", async () => {
  const before_ = hits.length;
  const r = await run("seclayer.mjs", ["scan", "https://example.com/" + "a".repeat(9000)]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /8000-char bash threshold/);
  assert.match(r.stderr, /--args-file/);
  assert.equal(hits.length, before_);
});
