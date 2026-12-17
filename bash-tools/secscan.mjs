#!/usr/bin/env node
/**
 * secscan — FreeHand one-bash surface for SecScan (Carlos, 2026-12-12).
 * Drop-in module: copy bash-tools/ into the SecScan tree (or run standalone).
 * Dispatches to the live remote MCP endpoint (Streamable HTTP JSON-RPC
 * tools/call) only after the MCP3 gate passes (pins / default-deny /
 * secret-egress / chained receipts). Ownership verification is enforced by
 * SecScan server-side, unchanged.
 *
 * Env: SECSCAN_MCP_TOKEN (Bearer, MCP scope — an ssk_ API token does NOT
 *      work here), SECSCAN_MCP_URL (default https://secscan.us/api/mcp),
 *      MCP3_BASH_PINS / MCP3_BASH_RECEIPTS overrides.
 * Arg names follow the recorded tool list; --json '{...}' merges raw args
 * for any field the positional mapping doesn't cover.
 */
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { makeGate } from "./mcp3.mjs";
import { writeThreeDocs, checkCommandSize } from "./docs.mjs";
import { readFileSync } from "node:fs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const DEFS = [
  { name: "scan_url", description: "POST /api/mcp tools/call scan_url", inputSchema: ["url"] },
  { name: "get_scan_status", description: "POST /api/mcp tools/call get_scan_status", inputSchema: ["scanId"] },
  { name: "get_report", description: "POST /api/mcp tools/call get_report", inputSchema: ["scanId"] },
  { name: "list_recent_scans", description: "POST /api/mcp tools/call list_recent_scans", inputSchema: ["limit"] },
  { name: "list_verified_domains", description: "POST /api/mcp tools/call list_verified_domains", inputSchema: [] },
  { name: "start_domain_verification", description: "POST /api/mcp tools/call start_domain_verification", inputSchema: ["domain"] },
  { name: "check_domain_verification", description: "POST /api/mcp tools/call check_domain_verification", inputSchema: ["domain"] },
  { name: "get_account", description: "POST /api/mcp tools/call get_account", inputSchema: [] },
];
const COMMANDS = {
  scan: ["scan_url", "url"], status: ["get_scan_status", "scanId"],
  report: ["get_report", "scanId"], list: ["list_recent_scans", null],
  domains: ["list_verified_domains", null],
  "verify-start": ["start_domain_verification", "domain"],
  "verify-check": ["check_domain_verification", "domain"],
  account: ["get_account", null],
};
const gate = makeGate({
  pinsFile: process.env.MCP3_BASH_PINS || resolve(HERE, ".pins-secscan.json"),
  receiptsFile: process.env.MCP3_BASH_RECEIPTS || resolve(HERE, ".receipts-secscan.jsonl"),
  defs: DEFS,
});
const URL_ = process.env.SECSCAN_MCP_URL || "https://secscan.us/api/mcp";
const HELP = `secscan — SecScan from bash (MCP3-gated)

Usage:
  secscan scan <url> [--json-args '{...}']
  secscan status <scanId> | secscan report <scanId>
  secscan list [--limit <n>] | secscan domains | secscan account
  secscan verify-start <domain> | secscan verify-check <domain>
  secscan gate-status         MCP3 pins + receipt-chain status
  Finished scans/reports write 3 artifacts to scan-docs/:
  01-console-logs.log, 02-raw-data.md, 03-report.html. --no-docs skips.
  Commands over 8000 chars fail loud: use --args-file <json> instead.
  secscan --help

Env: SECSCAN_MCP_TOKEN (MCP-scope Bearer), SECSCAN_MCP_URL
Unknown commands are denied by default (MCP3).`;

function fail(msg, code = 1) { console.error(msg); process.exit(code); }

async function callTool(name, args) {
  const token = process.env.SECSCAN_MCP_TOKEN;
  if (!token) fail("SECSCAN_MCP_TOKEN not set");
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 300_000);
  try {
    const res = await fetch(URL_, {
      method: "POST", signal: ctl.signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    });
    const text = await res.text();
    // Streamable HTTP may answer JSON or SSE (data: lines).
    let body = null;
    try { body = JSON.parse(text); } catch {
      for (const line of text.split("\n")) if (line.startsWith("data:")) { try { body = JSON.parse(line.slice(5)); } catch {} }
    }
    if (!res.ok || body?.error)
      fail(`secscan ${name} failed (${res.status}): ${JSON.stringify(body?.error || text.slice(0, 300))}`);
    const content = body?.result?.content;
    const outText = Array.isArray(content)
      ? content.map((c) => c.text || JSON.stringify(c)).join("\n")
      : JSON.stringify(body?.result ?? body, null, 2);
    console.log(outText);
    return outText;
  } catch (e) {
    if (e?.code) throw e;
    fail(`Could not reach SecScan MCP at ${URL_}: ${e?.message || e}`);
  } finally { clearTimeout(t); }
}

export async function main(argv) {
  const [cmd, ...rest] = argv;
  gate.ensurePins();
  const sizeCheck = checkCommandSize(argv, gate);
  if (!sizeCheck.ok) fail(sizeCheck.reason, 2);
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") return console.log(HELP);
  if (cmd === "gate-status") return console.log(JSON.stringify({ app: "secscan", url: URL_, ...gate.status() }, null, 2));
  const spec = COMMANDS[cmd];
  if (!spec) {
    const g = gate.gateCall(cmd, {});
    return fail(`INTEGRITY BLOCKED: ${g.reason || "unknown command (default-deny)"}`, 3);
  }
  const [tool, positionalKey] = spec;
  const args = {};
  const positional = rest.filter((a, i) => !a.startsWith("--") && !["--limit","--json-args","--args-file","--docs-dir"].includes(rest[i - 1]));
  if (positionalKey) {
    if (!positional[0]) fail(`Usage: secscan ${cmd} <${positionalKey}>`);
    args[positionalKey] = positional[0];
  }
  const li = rest.indexOf("--limit"); if (li >= 0) args.limit = Number(rest[li + 1]);
  const ji = rest.indexOf("--json-args");
  if (ji >= 0) { try { Object.assign(args, JSON.parse(rest[ji + 1])); } catch { fail("--json-args must be valid JSON"); } }
  const ai = rest.indexOf("--args-file");
  if (ai >= 0) { try { Object.assign(args, JSON.parse(readFileSync(rest[ai + 1], "utf8"))); } catch { fail("--args-file must contain valid JSON"); } }
  const g = gate.gateCall(tool, args);
  if (!g.ok) fail(`INTEGRITY BLOCKED: ${g.reason}`, 3);
  const text = await callTool(tool, args);
  if ((cmd === "scan" || cmd === "report") && !rest.includes("--no-docs")) {
    const di = rest.indexOf("--docs-dir");
    const files = writeThreeDocs({ app: "SecScan", target: args.url || args.scanId || cmd, text, gate,
      receiptsFile: process.env.MCP3_BASH_RECEIPTS || resolve(HERE, ".receipts-secscan.jsonl"),
      baseDir: di >= 0 ? rest[di + 1] : resolve(HERE, "scan-docs") });
    console.log(`artifacts (3/3):\n  ${files.consoleLogs}\n  ${files.rawData}\n  ${files.htmlReport}`);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) main(process.argv.slice(2));
