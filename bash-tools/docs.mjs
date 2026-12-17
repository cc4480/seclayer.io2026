/**
 * Three end-of-scan artifacts (Carlos spec, 2026-12-12): every finished scan
 * produces, in the app folder under scan-docs/<stamp>-<host>/:
 *   01-console-logs.log   command, gate receipts, dispatch + result lines
 *   02-raw-data.md        ALL raw data before the report (full JSON/text)
 *   03-report.html        SecScan RedTeam brand, dropdown findings
 * A scan is NOT done until all three exist — verified before returning;
 * a missing artifact throws loud, never a silent partial.
 */
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const slug = (s) => String(s || "scan").replace(/^https?:\/\//, "").replace(/[^a-zA-Z0-9.-]+/g, "-").slice(0, 60);
const stamp = () => new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export function writeThreeDocs({ app, target, report, text, gate, receiptsFile, baseDir, logLines = [] }) {
  const dir = join(baseDir, `${stamp()}-${slug(target)}`);
  mkdirSync(dir, { recursive: true });
  const r = report || {};
  const findings = r.securityFindings || r.findings || [];
  let receiptsTail = "";
  try { receiptsTail = readFileSync(receiptsFile, "utf8").trim().split("\n").slice(-10).join("\n"); } catch {}

  // 1. Console logs
  const consoleLog = [
    `[${new Date().toISOString()}] ${app} scan target=${target}`,
    ...logLines,
    `[gate] MCP3 status ${JSON.stringify(gate.status())}`,
    `[gate] recent receipts (hash-chained):`,
    receiptsTail,
    `[done] artifacts written to ${dir}`,
    "",
  ].join("\n");

  // 2. Raw data .md — everything before the report, unabridged
  const rawMd = text
    ? `# ${app} raw scan data\n\nTarget: ${target}\nGenerated: ${new Date().toISOString()}\n\n## Raw output\n\n${text}\n\n## Gate receipts\n\n\`\`\`jsonl\n${receiptsTail}\n\`\`\`\n`
    : [
        `# ${app} raw scan data`, ``,
        `Target: ${r.targetUrl || target}`,
        `Score: ${r.postureScore ?? r.score ?? "?"}  Severity: ${r.vulnerabilityLevel || r.severity || "?"}`,
        `Generated: ${new Date().toISOString()}`, ``,
        `## Full raw response (before report rendering)`, ``,
        "```json", JSON.stringify(r, null, 2), "```", ``,
        `## Gate receipts`, ``, "```jsonl", receiptsTail, "```", ``,
      ].join("\n");

  // 3. HTML report — SecScan RedTeam brand: deep rich blue, green/red pop,
  // every finding a dropdown with description + full info in one place.
  const sevColor = (s) => ({ critical: "#ff2d2d", high: "#ff2d2d", medium: "#ffb020", low: "#22e07a", info: "#22e07a" }[String(s).toLowerCase()] || "#9db8e8");
  const findingHtml = findings.length
    ? findings.map((f, i) => `
    <details>
      <summary><span class="sev" style="color:${sevColor(f.severity)}">[${esc(f.severity || "?")}]</span> ${esc(f.title || f.name || "finding")}</summary>
      <div class="body">
        ${f.category ? `<p><b>Category:</b> ${esc(f.category)}${f.owasp ? ` (${esc(f.owasp)})` : ""}</p>` : ""}
        ${f.endpoint ? `<p><b>Endpoint:</b> ${esc(f.endpoint)}</p>` : ""}
        ${f.description ? `<p><b>Description:</b> ${esc(f.description)}</p>` : ""}
        ${f.impact ? `<p><b>Impact:</b> ${esc(f.impact)}</p>` : ""}
        ${f.verification ? `<p><b>How it was found:</b> ${esc(f.verification)}</p>` : ""}
        ${f.fix ? `<p><b>Fix:</b> ${esc(f.fix)}</p>` : ""}
        ${f.agentPrompt ? `<p><b>Fix prompt:</b></p><pre>${esc(f.agentPrompt)}</pre>` : ""}
      </div>
    </details>`).join("\n")
    : text ? `<pre>${esc(text)}</pre>` : `<p class="ok">No findings returned.</p>`;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>${esc(app)} Report — ${esc(r.targetUrl || target)}</title>
<style>
  body{background:#04122e;color:#e8f0ff;font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;padding:32px}
  header{background:linear-gradient(135deg,#06245c,#04122e);border:1px solid #1450b4;border-radius:14px;padding:24px;margin-bottom:20px}
  h1{margin:0 0 8px;font-size:26px} .score{font-size:44px;font-weight:800;color:#22e07a}
  .sev{font-weight:700} .ok{color:#22e07a}
  details{background:#071a3f;border:1px solid #1450b4;border-radius:10px;margin:10px 0;padding:12px 16px}
  summary{cursor:pointer;font-weight:600} .body{margin-top:10px;color:#c9d9f8}
  pre{background:#020a1d;border:1px solid #1450b4;border-radius:8px;padding:12px;white-space:pre-wrap;overflow:auto}
  footer{color:#7d97c4;font-size:13px;margin-top:24px}
</style></head><body>
<header>
  <h1>${esc(app)} Security Report</h1>
  <div>Target: ${esc(r.targetUrl || target)}</div>
  ${r.postureScore ?? r.score ? `<div class="score">${esc(r.postureScore ?? r.score)}</div>
  <div>Severity: <span class="sev" style="color:${sevColor(r.vulnerabilityLevel || r.severity)}">${esc(r.vulnerabilityLevel || r.severity || "?")}</span></div>` : ""}
  ${r.analysisSummary || r.aiSummary ? `<p>${esc(r.analysisSummary || r.aiSummary)}</p>` : ""}
</header>
<h2>Findings (${findings.length})</h2>
${findingHtml}
<footer>Generated ${new Date().toISOString()} · MCP3-gated bash surface · receipts in 01-console-logs.log · raw data in 02-raw-data.md</footer>
</body></html>
`;

  const files = {
    consoleLogs: join(dir, "01-console-logs.log"),
    rawData: join(dir, "02-raw-data.md"),
    htmlReport: join(dir, "03-report.html"),
  };
  writeFileSync(files.consoleLogs, consoleLog);
  writeFileSync(files.rawData, rawMd);
  writeFileSync(files.htmlReport, html);
  // Scan is not done until all three exist.
  for (const [name, path] of Object.entries(files))
    if (!existsSync(path)) throw new Error(`scan artifact missing: ${name} (${path}) — scan NOT done`);
  gate.receipt("scan-docs", { app, target: String(target).slice(0, 120), dir, artifacts: 3 });
  return files;
}

/** Bash command size threshold (Carlos, 2026-12-12). Measured limits:
 *  shell ARG_MAX 2,097,152; codemode code schema: no length cap;
 *  bridge script arg ~8,000 chars. Sane threshold = 8,000: above it, fail
 *  LOUD (never silent truncation) and point at the file-based path. */
export const BASH_CMD_MAX_CHARS = Number(process.env.BASH_CMD_MAX_CHARS) || 8000;
export function checkCommandSize(argv, gate) {
  const size = argv.join(" ").length;
  if (size <= BASH_CMD_MAX_CHARS) return { ok: true, size };
  gate?.receipt("block-oversize", { size, max: BASH_CMD_MAX_CHARS });
  return {
    ok: false, size,
    reason: `command is ${size} chars, over the ${BASH_CMD_MAX_CHARS}-char bash threshold. ` +
      `Nothing was run or truncated. Put the payload in a file and use --args-file <path>, ` +
      `or split into smaller commands.`,
  };
}
