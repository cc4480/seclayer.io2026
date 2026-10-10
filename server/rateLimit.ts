import type { Request, Response, NextFunction } from 'express';
import { db } from './db.js';
import { config } from './config.js';

// Rate limiting with a PLUGGABLE store so the same middleware works both on a
// single node (default: in-memory) and across a horizontally-scaled fleet
// (wire a shared Redis store at boot via setRateLimitStore). The middleware API
// is unchanged — every call site still does `rateLimit({ windowMs, max,
// keyPrefix })` and gets an Express middleware.

// A rate-limit backend. `hit` records one request against `key` within a
// `windowMs` sliding window capped at `max`, and reports whether THIS request
// is over the limit (and, if so, how many seconds until it would be allowed).
// Async so a networked store (Redis) can back it; the in-memory store resolves
// synchronously.
export interface RateLimitStore {
  hit(key: string, windowMs: number, max: number): Promise<{ limited: boolean; retryAfterSec: number }>;
}

interface Bucket {
  hits: number[];
}

// Default single-node store: a minimal in-memory sliding window. State lives in
// this process only — correct for one instance, but N instances each keep their
// own buckets, so the effective limit becomes N×max. Swap for a shared store
// (Redis) via setRateLimitStore when running more than one instance.
export class MemoryRateLimitStore implements RateLimitStore {
  private buckets = new Map<string, Bucket>();

  constructor() {
    // Periodically evict buckets with no recent hits so the map can't grow
    // unbounded. unref so it never keeps the process (or a test) alive.
    setInterval(() => {
      const now = Date.now();
      for (const [key, bucket] of this.buckets) {
        if (bucket.hits.every((t) => now - t > 60 * 60 * 1000)) this.buckets.delete(key);
      }
    }, 10 * 60 * 1000).unref();
  }

  async hit(key: string, windowMs: number, max: number): Promise<{ limited: boolean; retryAfterSec: number }> {
    const now = Date.now();
    const bucket = this.buckets.get(key) || { hits: [] };
    bucket.hits = bucket.hits.filter((t) => now - t < windowMs);

    if (bucket.hits.length >= max) {
      const retryAfterSec = Math.ceil((windowMs - (now - bucket.hits[0])) / 1000);
      return { limited: true, retryAfterSec };
    }
    bucket.hits.push(now);
    this.buckets.set(key, bucket);
    return { limited: false, retryAfterSec: 0 };
  }
}

// A shared/networked store (Redis) implements the same interface — drop-in via
// setRateLimitStore at boot. Sketch of a Redis-backed sliding window using a
// sorted set per key (needs a redis client; test against a real Redis before
// relying on it):
//
//   class RedisRateLimitStore implements RateLimitStore {
//     constructor(private redis: RedisClient) {}
//     async hit(key, windowMs, max) {
//       const now = Date.now(), zkey = `rl:${key}`;
//       const m = this.redis.multi();
//       m.zremrangebyscore(zkey, 0, now - windowMs);   // drop hits outside the window
//       m.zcard(zkey);                                 // count in-window BEFORE adding
//       m.zadd(zkey, now, `${now}-${Math.random()}`);  // record this hit
//       m.pexpire(zkey, windowMs);                     // let the key self-expire
//       const res = await m.exec();
//       const count = Number(res[1]);
//       if (count >= max) { await this.redis.zrem(zkey, /* the member just added */); return { limited: true, retryAfterSec: ... }; }
//       return { limited: false, retryAfterSec: 0 };
//     }
//   }

// Shared store backed by the application database. Every replica counts into
// one bucket, so the limit means what it says regardless of how many instances
// are running — the property MemoryRateLimitStore cannot provide, where N
// instances each keep their own buckets and the effective limit becomes N x max.
//
// Only worth switching on when the database is actually shared: on SQLite there
// is exactly one instance by construction (one file, one attached volume), so
// the memory store is both correct and faster. installSharedRateLimitStore below
// keys off that.
export class DbRateLimitStore implements RateLimitStore {
  async hit(key: string, windowMs: number, max: number) {
    return db.rateLimitHit(key, windowMs, max);
  }
}

// Call once at boot, before any route middleware is created. Switches to the
// shared store when the app is running against a networked database (the same
// DATABASE_URL signal createDb() uses to pick the Postgres backend), and leaves
// the in-memory store in place otherwise. Returns whether it swapped, so the
// caller can log which regime is in force.
export function installSharedRateLimitStore(): boolean {
  if (!process.env.DATABASE_URL) return false;
  // The table may not exist yet on a database that predates it. Fire-and-forget so a
  // slow create never blocks boot: until it exists rateLimit() falls back to this
  // process's own buckets (looser across replicas, but still limiting), as it does
  // whenever the store errors.
  void db.ensureRateLimitSchema().catch((err) =>
    console.error('[rateLimit] could not ensure rate_limit_hits exists — limits fall back to per-process buckets:', err?.message || err));
  setRateLimitStore(new DbRateLimitStore());
  return true;
}

let activeStore: RateLimitStore = new MemoryRateLimitStore();

// Swap the rate-limit backend (e.g. to a Redis store) at boot, BEFORE any route
// middleware is created. Returns the previous store (handy for tests).
export function setRateLimitStore(store: RateLimitStore): RateLimitStore {
  const prev = activeStore;
  activeStore = store;
  return prev;
}

// req.ip already resolves X-Forwarded-For correctly per Express's `trust proxy`
// setting (server.ts only trusts it in production, behind our own proxy/LB) —
// reading the header directly here would let any caller spoof a fresh IP on
// every request (a different X-Forwarded-For value each time) and reset their
// own rate-limit bucket at will, in both dev and prod.
function clientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

// `keyFrom` buckets on something other than the client IP. IP alone is a weak
// identity in both directions: a client on CGNAT or mobile egresses from
// several addresses and multiplies its own allowance, while everyone behind
// one office NAT shares a bucket and can lock each other out. For an endpoint
// whose abuse target is a specific resource — the mailbox a sign-in code is sent
// to — bucketing on that resource is what actually protects it.
//
// Returning undefined SKIPS limiting for that request: the identity is absent
// (no email in the body), so there is nothing to bucket on and the handler's
// own validation will reject it. Compose with an IP-keyed limiter rather than
// replacing it — this is a second gate, not a substitute.
let fallback: MemoryRateLimitStore | undefined;
function fallbackStore(): MemoryRateLimitStore {
  return (fallback ??= new MemoryRateLimitStore());
}

export function rateLimit(opts: {
  windowMs: number;
  max: number;
  keyPrefix: string;
  message?: string;
  keyFrom?: (req: Request) => string | undefined;
}) {
  return async (req: Request, res: Response, next: NextFunction) => {
    // Checked per-request rather than captured when the middleware is built, so
    // a test can flip it without rebuilding the app. Non-prod only (see config).
    if (config.disableRateLimits) return next();
    const identity = opts.keyFrom ? opts.keyFrom(req) : clientIp(req);
    if (identity === undefined) return next();
    const key = `${opts.keyPrefix}:${identity}`;
    let result: { limited: boolean; retryAfterSec: number };
    try {
      result = await activeStore.hit(key, opts.windowMs, opts.max);
    } catch (err) {
      // Degrade to this process's own in-memory buckets on a store error (e.g.
      // a database blip). Failing fully OPEN switched every limit off — sign-in
      // brute-force protection included — for as long as the store was down;
      // failing closed would 429 every request. Per-replica limits are looser
      // (N replicas allow N x max) but still limits. Logged so it's visible.
      console.warn('[rateLimit] store error — using per-process fallback:', (err as any)?.message || err);
      result = await fallbackStore().hit(key, opts.windowMs, opts.max);
    }

    if (result.limited) {
      res.setHeader('Retry-After', String(result.retryAfterSec));
      return res.status(429).json({
        status: 'error',
        message: opts.message || 'Too many requests. Please slow down and try again shortly.',
      });
    }
    next();
  };
}
