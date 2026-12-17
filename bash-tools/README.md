# Bash tools — SecScan + SecLayer (FreeHand one-bash surface)

Carlos, 2026-12-12. The model gets ONE bash tool and discovers these CLIs
via `--help`, instead of carrying every MCP tool schema in context.
Every dispatch passes the MCP3 gate first (hash-pinned definitions,
default-deny unknown, secret-egress refusal, hash-chained receipts) —
bash is a new door, not a bypass. Ownership verification is enforced
server-side, unchanged: active probes only on a verified domain.

## Commands

```bash
# SecLayer (env: SECLAYER_API_KEY, SECLAYER_API_URL)
seclayer scan <url> [--aggressive] [--auth-header <value>] [--json]
seclayer list [--limit <1-100>] [--json]
seclayer report <scanId> [--json]
seclayer status            # MCP3 pins + receipt chain

# SecScan (env: SECSCAN_MCP_TOKEN [MCP-scope Bearer], SECSCAN_MCP_URL)
secscan scan <url> | secscan status <scanId> | secscan report <scanId>
secscan list [--limit <n>] | secscan domains | secscan account
secscan verify-start <domain> | secscan verify-check <domain>
secscan gate-status
```

Local container: `SECLAYER_API_URL=http://localhost:3000`.
SecScan drop-in: copy this whole `bash-tools/` folder into the SecScan
tree (only dependency is Node >= 18); it dispatches JSON-RPC `tools/call`
to `https://secscan.us/api/mcp`. `--json-args '{...}'` / `--args-file`
merge raw tool arguments.

## Three artifacts per finished scan

Scan is not done until all three exist (verified, loud failure if not),
in `scan-docs/<stamp>-<host>/` inside the app folder:

1. `01-console-logs.log` — dispatch lines, MCP3 status, gate receipts
2. `02-raw-data.md` — all raw data before the report, unabridged
3. `03-report.html` — SecScan RedTeam brand (deep rich blue, green/red),
   every finding a dropdown with description + full info + fix prompt

`--no-docs` skips, `--docs-dir <dir>` relocates. Pending scans (202)
write artifacts when `report` completes them.

## Bash command size threshold

Measured limits: shell `ARG_MAX` 2,097,152 chars; codemode `code`
schema has no length cap (timeout_ms max 300,000); bridge script arg
~8,000 chars. **Threshold set: 8,000 chars** (`BASH_CMD_MAX_CHARS`).
Over it, the CLI fails loud (exit 2, receipted) — nothing run, nothing
truncated — and points at `--args-file <json>` or splitting commands.

## Token surface (measured 2026-12-12, chars/4 approx)

- SecLayer MCP listing (3 tools, descriptions + schema): ~1,697 chars ≈ **424 tokens** in context every call
- Bash hint (`seclayer/secscan CLIs: run seclayer --help / secscan --help`): 71 chars ≈ **18 tokens**
- `--help` on demand only: seclayer 724 chars ≈ 181 tokens, secscan 662 ≈ 166
- SecScan MCP listing not measured (needs MCP token to list live tools)

## Tests

`node --test bash.test.mjs` — stub backends, no live calls: legit
scan/list/report, unknown default-deny, tampered pin, secret egress,
receipt chain, three artifacts, oversize loud failure.
