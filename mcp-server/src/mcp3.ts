/**
 * MCP3 layer (Carlos, 2026-12-12) — ported from super-anything integrity.mjs.
 * Hash-pinned tool definitions, default-deny unknown/unpinned, exact-name
 * dispatch, secret-egress refusal, hash-chained receipts. Server-side only:
 * zero added model-facing tokens.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, appendFileSync, statSync, openSync, readSync, closeSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = (() => { try { return dirname(fileURLToPath(import.meta.url)); } catch { return process.cwd(); } })();
const PINS_FILE = process.env.MCP3_TOOL_PINS || resolve(HERE, "tool-pins.json");
const RECEIPTS_FILE = process.env.MCP3_RECEIPTS || resolve(HERE, ".receipts.jsonl");
const GENESIS = "0".repeat(64);
export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export function canonical(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
export interface ToolDef { name: string; description?: string; inputSchema?: unknown }
export const toolPin = (e: ToolDef) => sha256(canonical({ name: e.name, description: e.description || "", inputSchema: e.inputSchema || {} }));

function lastReceipt(): any {
  try {
    const size = statSync(RECEIPTS_FILE).size; if (!size) return null;
    const fd = openSync(RECEIPTS_FILE, "r"); const len = Math.min(size, 65536);
    const buf = Buffer.alloc(len); readSync(fd, buf, 0, len, size - len); closeSync(fd);
    const lines = buf.toString("utf8").trim().split("\n");
    return JSON.parse(lines[lines.length - 1]);
  } catch { return null; }
}
export function receipt(event: string, fields: Record<string, unknown> = {}) {
  try {
    const prev = lastReceipt();
    const rec: any = { seq: prev ? prev.seq + 1 : 1, ts: new Date().toISOString(), event, ...fields, prev: prev ? prev.hash : GENESIS };
    rec.hash = sha256(canonical(rec));
    appendFileSync(RECEIPTS_FILE, JSON.stringify(rec) + "\n");
    return rec;
  } catch { return null; }
}
export function verifyReceiptChain() {
  try {
    const lines = readFileSync(RECEIPTS_FILE, "utf8").trim().split("\n").filter(Boolean);
    let prev = GENESIS;
    for (let i = 0; i < lines.length; i++) {
      const rec = JSON.parse(lines[i]); const { hash, ...rest } = rec;
      if (rec.prev !== prev || rec.seq !== i + 1 || sha256(canonical(rest)) !== hash)
        return { ok: false, count: lines.length, brokenAt: i + 1 };
      prev = hash;
    }
    return { ok: true, count: lines.length };
  } catch (e: any) { return { ok: false, count: 0, error: String(e?.message || e) }; }
}
let pins: any = null;
function loadPins() { if (pins) return pins; try { pins = JSON.parse(readFileSync(PINS_FILE, "utf8")); } catch { pins = null; } return pins; }
export function ensurePins(entries: ToolDef[]) {
  if (loadPins()) return { enrolled: false, tools: Object.keys(pins.tools || {}).length };
  pins = { version: 1, enrolledAt: new Date().toISOString(), tools: {} };
  for (const e of entries) pins.tools[e.name] = toolPin(e);
  writeFileSync(PINS_FILE, JSON.stringify(pins, null, 2) + "\n");
  receipt("enroll", { tools: entries.length });
  return { enrolled: true, tools: entries.length };
}
export function verifyTool(entry: ToolDef) {
  const p = loadPins();
  if (!p) return { ok: false, reason: "no pin file (integrity not enrolled)" };
  const pinned = (p.tools || {})[entry.name];
  if (!pinned) return { ok: false, reason: "unpinned tool (default-deny)" };
  const actual = toolPin(entry);
  if (actual !== pinned) return { ok: false, reason: "tool definition pin mismatch (description/schema changed since enrollment)", pinned: pinned.slice(0, 12), actual: actual.slice(0, 12) };
  return { ok: true, pin: pinned };
}
const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)/i;
export function secretEgressCheck(args: unknown) {
  let text: string; try { text = JSON.stringify(args || {}); } catch { return { ok: true }; }
  if (!text || text.length < 12) return { ok: true };
  for (const [name, value] of Object.entries(process.env)) {
    if (!SECRET_NAME.test(name) || !value || value.length < 12) continue;
    // authHeader is a legitimate scan input; the server's own env credentials are not.
    if (text.includes(value)) return { ok: false, reason: `tool args contain a credential value from the server environment (${name})` };
  }
  return { ok: true };
}
/** Gate one call: exact pinned definition + egress. Receipts every outcome. */
export function gateCall(entry: ToolDef, args: unknown) {
  const v = verifyTool(entry);
  if (!v.ok) { receipt("block-tool", { tool: entry.name, reason: v.reason }); return v; }
  const eg = secretEgressCheck(args);
  if (!eg.ok) { receipt("block-egress", { tool: entry.name, reason: eg.reason }); return eg; }
  receipt("call-ok", { tool: entry.name });
  return { ok: true };
}
export function mcp3Status() {
  const p = loadPins();
  return { pinnedTools: p ? Object.keys(p.tools || {}).length : 0, enrolledAt: p?.enrolledAt ?? null, receipts: verifyReceiptChain() };
}
