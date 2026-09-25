// Account-scoped routes: continuous-monitoring targets, the Slack-compatible
// alert webhook, credit balance + Stripe checkout, and developer API keys.
import express from "express";
import { db, cleanUrl } from "../db.js";
import { config } from "../config.js";
import { deepseekKeyStatus } from "./deepseekKeyStatus.js";
import { isEncryptionConfigured } from "../dbCrypto.js";
import { assertScanTargetSafe } from "../scanner.js";
import { computeNextRun } from "../schedule.js";
import { activeProbesUnlocked } from "../activeProbeGate.js";
import { createCheckoutSession, isStripeConfigured } from "../stripe.js";
import { asyncHandler } from "../asyncHandler.js";
import { rateLimit } from "../rateLimit.js";
import type { RouteContext } from "./context.js";

export function registerAccountRoutes(app: express.Express, ctx: RouteContext) {
  const { requireAuth, getUserId, processScanJob } = ctx;

  // The next automated run for a target, from its own cadence — used by
  // "scan now" to reset the countdown after a manual run.
  const nextRunFor = (t: { frequencyDays: number; scanHour?: number | null; scanMinute?: number | null; scanWeekday?: number | null }) =>
    computeNextRun(new Date(), {
      frequencyDays: t.frequencyDays,
      hour: t.scanHour,
      minute: t.scanMinute,
      weekday: t.scanWeekday,
    }).toISOString();

  // --- Continuous Monitoring ---
  // Each target is enriched with its most recent scan (any status) so the
  // dashboard can show the last result and link straight to that report.
  app.get("/api/monitoring", requireAuth, asyncHandler(async (req, res) => {
    const userId = getUserId(req);
    const monitoredTargets = await Promise.all((await db.listMonitoredTargets(userId)).map(async (t) => {
      const last = (await db.getLatestScanForUrl(userId, t.url));
      return {
        ...t,
        lastScan: last
          ? {
              id: last.id,
              status: last.status,
              score: last.score,
              severity: last.severity,
              createdAt: last.createdAt,
              completedAt: last.completedAt,
            }
          : null,
      };
    }));
    res.json({ monitoredTargets });
  }));

  app.post("/api/monitoring", requireAuth, asyncHandler(async (req, res) => {
    const { url, frequencyDays = 7, hour, minute, weekday } = req.body || {};
    if (!url || typeof url !== "string") {
      return res.status(400).json({ error: "url is required" });
    }

    // Reject SSRF/malformed targets up front — every other endpoint that
    // accepts a URL (scans, MCP, domain verification, the alert webhook)
    // validates at the moment it's supplied, not only once a scan attempt
    // eventually happens. Without this, a bad or unsafe target was silently
    // accepted and would just fail forever on every tick with only a
    // server-side log line, no feedback to the user.
    try {
      await assertScanTargetSafe(url);
    } catch (e: any) {
      return res.status(400).json({ error: e?.message || "Target URL cannot be monitored." });
    }

    const userId = getUserId(req);
    const normalized = cleanUrl(url);
    if ((await db.listMonitoredTargets(userId)).some((t) => cleanUrl(t.url) === normalized)) {
      return res.status(409).json({ error: "This URL is already being monitored." });
    }

    const target = (await db.addMonitoredTarget(userId, url, {
      frequencyDays: Number(frequencyDays) || 7,
      hour: hour == null || hour === "" ? null : Number(hour),
      minute: minute == null || minute === "" ? null : Number(minute),
      weekday: weekday == null || weekday === "" ? null : Number(weekday),
    }));
    res.json({ status: "ok", target });
  }));

  // Update a monitor in place. Two independent edits share this route:
  //  • pause/resume — { paused: boolean } (paused targets keep their config but
  //    are never picked up by the worker; see db.listDueMonitoredTargets), and
  //  • edit cadence — any of { frequencyDays, hour, minute, weekday }, so a user
  //    can change how often / when a monitor runs without deleting and
  //    re-creating it. Unspecified schedule fields keep their current value.
  app.patch("/api/monitoring/:id", requireAuth, asyncHandler(async (req, res) => {
    const userId = getUserId(req);
    const body = req.body || {};

    // Pause/resume.
    if (typeof body.paused === "boolean") {
      if (!(await db.setMonitoredPaused(userId, req.params.id, body.paused))) {
        return res.status(404).json({ error: "Monitored target not found" });
      }
      return res.json({ status: "ok", paused: body.paused });
    }

    // Edit cadence. Accept a partial change and merge it over the current values.
    const hasSchedule = ["frequencyDays", "hour", "minute", "weekday"].some((k) => k in body);
    if (hasSchedule) {
      const existing = (await db.getMonitoredTarget(userId, req.params.id));
      if (!existing) {
        return res.status(404).json({ error: "Monitored target not found" });
      }
      // null explicitly clears a time-of-day/weekday field; undefined keeps it.
      const merge = (key: "hour" | "minute" | "weekday", current: number | null | undefined) =>
        key in body ? (body[key] == null || body[key] === "" ? null : Number(body[key])) : current ?? null;
      const schedule = {
        frequencyDays: "frequencyDays" in body ? Number(body.frequencyDays) || 7 : existing.frequencyDays,
        hour: merge("hour", existing.scanHour),
        minute: merge("minute", existing.scanMinute),
        weekday: merge("weekday", existing.scanWeekday),
      };
      // Reject out-of-range values so a bad edit can't schedule a run that never
      // fires (or fires at a nonsense time).
      const badRange =
        schedule.frequencyDays < 1 ||
        (schedule.hour != null && (schedule.hour < 0 || schedule.hour > 23)) ||
        (schedule.minute != null && (schedule.minute < 0 || schedule.minute > 59)) ||
        (schedule.weekday != null && (schedule.weekday < 0 || schedule.weekday > 6)) ||
        Number.isNaN(schedule.frequencyDays);
      if (badRange) {
        return res.status(400).json({ error: "Invalid schedule: frequencyDays ≥ 1, hour 0–23, minute 0–59, weekday 0–6 (0=Sunday)." });
      }
      const target = (await db.updateMonitoredSchedule(userId, req.params.id, schedule));
      if (!target) {
        return res.status(404).json({ error: "Monitored target not found" });
      }
      return res.json({ status: "ok", target });
    }

    return res.status(400).json({
      error: "Provide `paused` (boolean) to pause/resume, or schedule fields (frequencyDays, hour, minute, weekday) to change the cadence.",
    });
  }));

  // Run a monitored target's scan immediately, on demand — the same launch path
  // the worker uses (credit check + deduct, SSRF re-validation, active-probe
  // gating), then reset the countdown to the next automated run so an on-demand
  // scan doesn't cause an immediate duplicate on the next tick.
  // Same per-user fairness gate as POST /api/scans — this launches a full scan
  // in-process, so without it the scan limiter could be bypassed from here.
  const scanNowLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    keyPrefix: "scan-now-user",
    keyFrom: (req) => getUserId(req) || undefined,
    message: "Scan rate limit reached. Please wait a moment before launching more scans.",
  });
  app.post("/api/monitoring/:id/scan-now", requireAuth, scanNowLimiter, asyncHandler(async (req, res) => {
    const userId = getUserId(req);
    const target = (await db.getMonitoredTarget(userId, req.params.id));
    if (!target) {
      return res.status(404).json({ error: "Monitored target not found" });
    }

    const user = (await db.getUser(userId));
    if (!user) {
      return res.status(404).json({ error: "User profile not found" });
    }
    // In free mode scans cost nothing; the credit gate is skipped entirely.
    if (!config.freeMode && user.credits < 1) {
      return res.status(402).json({ error: "No credits remaining. Please purchase scan credits to run a scan." });
    }
    if ((await db.countInFlightScans(userId)) >= config.maxInFlightScansPerUser) {
      return res.status(429).json({ error: `You already have ${config.maxInFlightScansPerUser} scans queued or running. Wait for one to finish before starting another.` });
    }

    try {
      await assertScanTargetSafe(target.url);
    } catch (e: any) {
      return res.status(400).json({ error: e?.message || "This target cannot be scanned." });
    }

    // Re-check the balance at the moment of deduction (single synchronous
    // read-then-write) so a concurrent launch can't share one credit. Skipped
    // in free mode.
    if (!config.freeMode && !(await db.deductCredits(userId, 1))) {
      return res.status(402).json({ error: "No credits remaining. Please purchase scan credits to run a scan." });
    }

    const scan = (await db.createScan(userId, target.url));
    (await db.markMonitoredScanned(target.id, new Date().toISOString(), nextRunFor(target)));
    const allowActiveProbes = await activeProbesUnlocked(userId, target.url);
    processScanJob(scan.id, allowActiveProbes);
    res.json({ status: "ok", scan });
  }));

  app.delete("/api/monitoring/:id", requireAuth, asyncHandler(async (req, res) => {
    if (!(await db.removeMonitoredTarget(getUserId(req), req.params.id))) {
      return res.status(404).json({ error: "Monitored target not found" });
    }
    res.json({ status: "ok" });
  }));

  // --- Alert webhook (Slack-compatible) ---
  app.put("/api/user/webhook", requireAuth, asyncHandler(async (req, res) => {
    const { url } = req.body || {};
    if (url) {
      if (typeof url !== "string") {
        return res.status(400).json({ status: "error", message: "Webhook must be an http(s) URL, or empty to disable." });
      }
      // Block internal/reserved destinations (SSRF) at set time; delivery is
      // re-validated as well in case DNS changes later.
      try {
        await assertScanTargetSafe(url.trim());
      } catch {
        return res.status(400).json({ status: "error", message: "Webhook must be a public http(s) URL (internal/reserved addresses are not allowed)." });
      }
    }
    const user = (await db.setUserWebhook(getUserId(req), url ? url.trim() : null));
    res.json({ status: "ok", notifyWebhook: user?.notifyWebhook ?? null });
  }));

  // --- Weekly monitoring digest email (opt-in) ---
  app.put("/api/user/email-digest", requireAuth, asyncHandler(async (req, res) => {
    const { enabled } = req.body || {};
    if (typeof enabled !== "boolean") {
      return res.status(400).json({ status: "error", message: "enabled (boolean) is required." });
    }
    const user = (await db.setEmailDigest(getUserId(req), enabled));
    res.json({ status: "ok", emailDigest: user?.emailDigest ?? false });
  }));

  // --- Personal DeepSeek API key (bring-your-own-key) ---
  // Lets a user supply their own DeepSeek key so their scans get full AI reports
  // even when the server has no global key (e.g. free mode). Send an empty/null
  // key to clear it. The raw key is never returned — only a set/preview status.
  app.put("/api/user/deepseek-key", requireAuth, asyncHandler(async (req, res) => {
    const { key } = req.body || {};
    if (key != null && typeof key !== "string") {
      return res.status(400).json({ status: "error", message: "key must be a string, or empty to remove." });
    }
    const trimmed = typeof key === "string" ? key.trim() : "";
    if (trimmed && (trimmed.length < 20 || /\s/.test(trimmed))) {
      return res.status(400).json({ status: "error", message: "That doesn't look like a valid DeepSeek API key (it should start with 'sk-' and contain no spaces)." });
    }
    const userId = getUserId(req);
    // Storing a key means holding a live, billable third-party credential, and
    // the database layer now seals it with ENCRYPTION_KEY. Without that key
    // configured there is no safe way to keep it, so refuse rather than fall
    // back to the cleartext column this replaced. Clearing a key (empty body)
    // still works, so a user is never trapped with a key they cannot remove.
    if (trimmed && !isEncryptionConfigured()) {
      return res.status(503).json({
        status: "error",
        message:
          "This server cannot store personal API keys yet: it has no ENCRYPTION_KEY configured. " +
          "Scans still run using the server's own AI key.",
      });
    }
    (await db.setUserDeepseekKey(userId, trimmed || null));
    res.json({ status: "ok", ...deepseekKeyStatus((await db.getUserDeepseekKey(userId))) });
  }));

  // --- Credits ---
  app.get("/api/credits", requireAuth, asyncHandler(async (req, res) => {
    const userId = getUserId(req);
    const user = (await db.getUser(userId));
    if (!user) return res.status(404).json({ message: "User not found" });
    res.json({ credits: user.credits, transactions: (await db.listTransactions(userId)) });
  }));

  // Real Stripe Checkout. Returns a hosted checkout URL; credits are granted by
  // the verified webhook after payment, never here.
  app.post("/api/credits/checkout", requireAuth, asyncHandler(async (req, res) => {
    if (!isStripeConfigured()) {
      return res.status(503).json({ status: "error", message: "Payments are not currently available. Please contact support." });
    }
    const { pack } = req.body;
    // Trusted base only (APP_URL enforced in production); dev falls back to host.
    const base = config.appUrl || `${req.protocol}://${req.get("host")}`;
    try {
      const url = await createCheckoutSession(getUserId(req), pack, base);
      res.json({ status: "ok", url });
    } catch (err: any) {
      const msg = err?.message || "Could not start checkout.";
      const code = /invalid credit pack/i.test(msg) ? 400 : 502;
      res.status(code).json({ status: "error", message: msg });
    }
  }));

  // API Key routes for developer MCP usecases
  app.get("/api/keys", requireAuth, asyncHandler(async (req, res) => {
    res.json({ keys: (await db.listApiKeys(getUserId(req))) });
  }));

  // The raw key is returned ONLY in this response — it is never stored and
  // will never be shown again. The client must copy it now.
  app.post("/api/keys", requireAuth, asyncHandler(async (req, res) => {
    const { apiKey, rawKey } = (await db.generateApiKey(getUserId(req)));
    res.json({ status: "ok", key: apiKey, rawKey });
  }));

  app.delete("/api/keys/:id", requireAuth, asyncHandler(async (req, res) => {
    if (!(await db.revokeApiKey(getUserId(req), req.params.id))) {
      return res.status(404).json({ status: "error", message: "Key not found or could not be revoked" });
    }
    res.json({ status: "ok" });
  }));
}
