#!/usr/bin/env node
/**
 * seclayer — FreeHand one-bash surface for SecLayer (Carlos, 2026-12-12).
 * The model gets ONE bash tool and discovers this CLI via --help, instead of
 * carrying every MCP tool schema in context. Every dispatch passes the MCP3
 * gate (pins / default-deny / secret-egress / chained receipts) first, and
 * the server gates again — ownership verification is unchanged (active
 * probes only on a verified domain, enforced server-side).
 *
 * Env: SECLAYER_API_KEY (required for scan/list/report),
 *      SECLAYER_API_URL (default https://seclayer.app; local container:
 *      http://localhost:3000), MCP3_BASH_PINS / MCP3_BASH_RECEIPTS overrides.
 */
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { makeGate } from "./mcp3.mjs";
import { writeThreeDocs, checkCommandSize } from "./docs.mjs";
import { readFileSync } from "node:fs";

const HERE = dirname(fileURLToPath(import.meta.url));
// Same definitions the server pins (server/routes/mcp.ts) — same hashes.
export const DEFS = [
  { name: "seclayer_scan", description: "POST /api/mcp/scan", inputSchema: ["url", "authHeader", "aggressiveProbes"] },
  { name: "seclayer_list_scans", description: "GET /api/mcp/scans", inputSchema: ["limit"] },
  { name: "seclayer_get_report", description: "GET /api/mcp/scans/:id", inputSchema: ["id"] },
];
const gate = makeGate({
  pinsFile: process.env.MCP3_BASH_PINS || resolve(HERE, ".pins-seclayer.json"),
  receiptsFile: process.env.MCP3_BASH_RECEIPTS || resolve(HERE, ".receipts-seclayer.jsonl"),
  defs: DEFS,
});
const BASE = (process.env.SECLAYER_API_URL || "https://seclayer.app").replace(/\/+$/, "");
const HELP = `seclayer — SecLayer security scans from bash (MCP3-gated)

Usage:
  seclayer scan <url> [--aggressive] [--auth-header <value>] [--json]
  seclayer list [--limit <1-100>] [--json]
  seclayer report <scanId> [--json]
  seclayer status            MCP3 pins + receipt-chain status
  Finished scans write 3 artifacts to scan-docs/: 01-console-logs.log,
  02-raw-data.md, 03-report.html. --no-docs skips, --docs-dir relocates.
  Commands over 8000 chars fail loud: use --args-file <json> instead.
  seclayer --help

Env: SECLAYER_API_KEY, SECLAYER_API_URL (default https://seclayer.app)
Active probing only runs on domains the key owner has verified; otherwise
passive recon only. Unknown commands are denied by default (MCP3).`;

function fail(msg, code = 1) { console.error(msg); process.exit(code); }
function blocked(reason) { fail(`INTEGRITY BLOCKED: ${reason}`, 3); }
async function http(path, opts = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), opts.timeoutMs || 300_000);
  try {
    const res = await fetch(BASE + path, { ...opts, signal: ctl.signal });
    const text = await res.text();
    let body; try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 500) }; }
    return { status: res.status, ok: res.ok, body };
  } catch (e) {
    fail(`Could not reach SecLayer backend at ${BASE}: ${e?.message || e}`);
  } finally { clearTimeout(t); }
}
function print(body, json, summary) {
  if (json) return console.log(JSON.stringify(body, null, 2));
  console.log(summary(body));
}
const summarizeScan = (b) => {
  const r = b.report || b;
  const lines = [`${r.targetUrl || r.url || "scan"}  score=${r.postureScore ?? r.score ?? "?"}  severity=${r.vulnerabilityLevel || r.severity || "?"}${r.status ? `  status=${r.status}` : ""}`];
  const summary = r.analysisSummary || r.executiveSummary || r.aiSummary;
  if (summary) lines.push(String(summary).slice(0, 600));
  for (const f of (r.securityFindings || r.findings || []).slice(0, 20))
    lines.push(`- [${f.severity || "?"}] ${f.title || f.name || "finding"}`);
  if (b.pollUrl) lines.push(`still running: seclayer report ${r.id || ""}  (${b.pollUrl})`);
  return lines.join("\n");
};

export async function main(argv) {
  const [cmd, ...rest] = argv;
  const json = rest.includes("--json");
  const arg = (flag) => { const i = rest.indexOf(flag); return i >= 0 ? rest[i + 1] : undefined; };
  const positional = rest.filter((a, i) => !a.startsWith("--") && !["--limit","--auth-header","--docs-dir","--args-file"].includes(rest[i - 1]));
  gate.ensurePins();
  const sizeCheck = checkCommandSize(argv, gate);
  if (!sizeCheck.ok) fail(sizeCheck.reason, 2);
  const docsFor = (target, report, logLines = []) => {
    if (rest.includes("--no-docs")) return;
    const files = writeThreeDocs({ app: "SecLayer", target, report, gate,
      receiptsFile: process.env.MCP3_BASH_RECEIPTS || resolve(HERE, ".receipts-seclayer.jsonl"),
      baseDir: arg("--docs-dir") || resolve(HERE, "scan-docs"), logLines });
    console.log(`artifacts (3/3):\n  ${files.consoleLogs}\n  ${files.rawData}\n  ${files.htmlReport}`);
  };

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") return console.log(HELP);
  if (cmd === "status") return console.log(JSON.stringify({ app: "seclayer", base: BASE, ...gate.status() }, null, 2));

  const apiKey = process.env.SECLAYER_API_KEY;
  if (cmd === "scan") {
    const url = positional[0];
    if (!url) fail("Usage: seclayer scan <url> [--aggressive]");
    let aggressiveProbes = rest.includes("--aggressive");
    if (arg("--args-file")) { const extra = JSON.parse(readFileSync(arg("--args-file"), "utf8")); aggressiveProbes = extra.aggressiveProbes ?? aggressiveProbes; }
    const g = gate.gateCall("seclayer_scan", { url, aggressiveProbes }); // authHeader/key excluded: legit inputs
    if (!g.ok) blocked(g.reason);
    if (!apiKey) fail("SECLAYER_API_KEY not set");
    const r = await http("/api/mcp/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, apiKey, authHeader: arg("--auth-header"), aggressiveProbes }),
    });
    if (!r.ok && r.status !== 202) fail(`scan failed (${r.status}): ${JSON.stringify(r.body).slice(0, 400)}`);
    print(r.body, json, summarizeScan);
    if (r.status !== 202) docsFor(url, r.body, [`[dispatch] POST /api/mcp/scan -> ${r.status}`, `[result] score=${r.body.postureScore ?? '?'} findings=${(r.body.securityFindings||[]).length}`]);
    else console.log("scan pending: docs are written when `seclayer report <id>` completes it");
    return;
  }
  if (cmd === "list") {
    const limit = Number(arg("--limit") || 20);
    const g = gate.gateCall("seclayer_list_scans", { limit });
    if (!g.ok) blocked(g.reason);
    if (!apiKey) fail("SECLAYER_API_KEY not set");
    const r = await http(`/api/mcp/scans?limit=${encodeURIComponent(limit)}`, { headers: { "X-API-Key": apiKey }, timeoutMs: 30_000 });
    if (!r.ok) fail(`list failed (${r.status}): ${JSON.stringify(r.body).slice(0, 400)}`);
    return print(r.body, json, (b) => (b.scans || b.items || []).map((s) =>
      `${s.id}  ${s.status || "?"}  score=${s.score ?? "?"}  ${s.url || s.target || ""}`).join("\n") || "no scans");
  }
  if (cmd === "report") {
    const id = positional[0];
    if (!id) fail("Usage: seclayer report <scanId>");
    const g = gate.gateCall("seclayer_get_report", { id });
    if (!g.ok) blocked(g.reason);
    if (!apiKey) fail("SECLAYER_API_KEY not set");
    const r = await http(`/api/mcp/scans/${encodeURIComponent(id)}`, { headers: { "X-API-Key": apiKey }, timeoutMs: 30_000 });
    if (!r.ok) fail(`report failed (${r.status}): ${JSON.stringify(r.body).slice(0, 400)}`);
    print(r.body, json, summarizeScan);
    docsFor(r.body.targetUrl || id, r.body, [`[dispatch] GET /api/mcp/scans/${id} -> ${r.status}`]);
    return;
  }
  // Unknown subcommand: default-deny through the gate, receipted.
  const g = gate.gateCall(`seclayer_${cmd}`, {});
  blocked(g.reason || "unknown command (default-deny)");
}

if (import.meta.url === `file://${process.argv[1]}`) main(process.argv.slice(2));
