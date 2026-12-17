/**
 * MCP3 gate for the bash surface (Carlos, 2026-12-12).
 * Same rules as mcp-server/src/mcp3.ts and server/mcp3.ts: sha256-pinned
 * tool definitions, default-deny unknown/unpinned, exact-name dispatch,
 * secret-egress refusal, hash-chained receipts. The bash path goes through
 * this gate before any dispatch — bash is a new door, not a bypass.
 * Dependency-free Node >= 18.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, statSync, openSync, readSync, closeSync } from "node:fs";

const GENESIS = "0".repeat(64);
export const sha256 = (s) => createHash("sha256").update(s).digest("hex");
export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}
export const toolPin = (e) =>
  sha256(canonical({ name: e.name, description: e.description || "", inputSchema: e.inputSchema || {} }));

export function makeGate({ pinsFile, receiptsFile, defs, surface = "bash" }) {
  let pins = null;
  const loadPins = () => {
    if (pins) return pins;
    try { pins = JSON.parse(readFileSync(pinsFile, "utf8")); } catch { pins = null; }
    return pins;
  };
  function lastReceipt() {
    try {
      const size = statSync(receiptsFile).size; if (!size) return null;
      const fd = openSync(receiptsFile, "r"); const len = Math.min(size, 65536);
      const buf = Buffer.alloc(len); readSync(fd, buf, 0, len, size - len); closeSync(fd);
      const lines = buf.toString("utf8").trim().split("\n");
      return JSON.parse(lines[lines.length - 1]);
    } catch { return null; }
  }
  function receipt(event, fields = {}) {
    try {
      const prev = lastReceipt();
      const rec = { seq: prev ? prev.seq + 1 : 1, ts: new Date().toISOString(), surface, event, ...fields, prev: prev ? prev.hash : GENESIS };
      rec.hash = sha256(canonical(rec));
      appendFileSync(receiptsFile, JSON.stringify(rec) + "\n");
      return rec;
    } catch { return null; }
  }
  function verifyReceiptChain() {
    try {
      const lines = readFileSync(receiptsFile, "utf8").trim().split("\n").filter(Boolean);
      let prev = GENESIS;
      for (let i = 0; i < lines.length; i++) {
        const rec = JSON.parse(lines[i]); const { hash, ...rest } = rec;
        if (rec.prev !== prev || rec.seq !== i + 1 || sha256(canonical(rest)) !== hash)
          return { ok: false, count: lines.length, brokenAt: i + 1 };
        prev = hash;
      }
      return { ok: true, count: lines.length };
    } catch (e) { return { ok: false, count: 0, error: String(e?.message || e) }; }
  }
  function ensurePins() {
    if (loadPins()) return { enrolled: false, tools: Object.keys(pins.tools || {}).length };
    pins = { version: 1, enrolledAt: new Date().toISOString(), tools: {} };
    for (const e of defs) pins.tools[e.name] = toolPin(e);
    writeFileSync(pinsFile, JSON.stringify(pins, null, 2) + "\n");
    receipt("enroll", { tools: defs.length });
    return { enrolled: true, tools: defs.length };
  }
  function verifyTool(entry) {
    const p = loadPins();
    if (!p) return { ok: false, reason: "no pin file (integrity not enrolled)" };
    const pinned = (p.tools || {})[entry.name];
    if (!pinned) return { ok: false, reason: "unpinned tool (default-deny)" };
    const actual = toolPin(entry);
    if (actual !== pinned)
      return { ok: false, reason: "tool definition pin mismatch (description/schema changed since enrollment)", pinned: pinned.slice(0, 12), actual: actual.slice(0, 12) };
    return { ok: true, pin: pinned };
  }
  const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)/i;
  function secretEgressCheck(args) {
    let text; try { text = JSON.stringify(args || {}); } catch { return { ok: true }; }
    if (!text || text.length < 12) return { ok: true };
    for (const [name, value] of Object.entries(process.env)) {
      if (!SECRET_NAME.test(name) || !value || value.length < 12) continue;
      if (text.includes(value))
        return { ok: false, reason: `tool args contain a credential value from the environment (${name})` };
    }
    return { ok: true };
  }
  /** Gate one call by exact tool name. Unknown name = default-deny + receipt. */
  function gateCall(toolName, args) {
    const def = defs.find((d) => d.name === toolName);
    if (!def) { receipt("block-tool", { tool: toolName, reason: "unknown tool (default-deny)" }); return { ok: false, reason: "unknown tool (default-deny)" }; }
    const v = verifyTool(def);
    if (!v.ok) { receipt("block-tool", { tool: toolName, reason: v.reason }); return v; }
    const eg = secretEgressCheck(args);
    if (!eg.ok) { receipt("block-egress", { tool: toolName, reason: eg.reason }); return eg; }
    receipt("call-ok", { tool: toolName });
    return { ok: true };
  }
  function status() {
    const p = loadPins();
    return { pinnedTools: p ? Object.keys(p.tools || {}).length : 0, enrolledAt: p?.enrolledAt ?? null, receipts: verifyReceiptChain() };
  }
  return { ensurePins, gateCall, receipt, verifyReceiptChain, status, defs };
}
