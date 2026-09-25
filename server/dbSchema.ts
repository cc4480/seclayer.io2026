// Database schema + migrations. Owns the CREATE TABLE definitions, the additive
// ALTER-based column migrations (safe to re-run every boot), and the one-time
// data fix-ups. Extracted from db.ts so the persistence class is queries +
// business logic, not DDL. runMigrations is called once from the SqliteDb
// constructor.
import type Database from "better-sqlite3";
import { hashToken, maskKey, LEGACY_RAW_KEY_PATTERN } from "./dbCrypto.js";

function addColumnIfMissing(db: Database.Database, table: string, column: string, decl: string) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${decl}`);
  }
}

// One-time (idempotent, safe to re-run every boot) upgrade: earlier versions
// stored API keys in plaintext in api_keys.key. Rewrite any row still in the
// raw "sl_live_<32 hex>" format to store only its SHA-256 hash, plus a
// display-safe preview, so a database read alone can never yield a usable key.
function migrateLegacyPlaintextApiKeys(db: Database.Database) {
  const rows = db.prepare("SELECT id, key FROM api_keys").all() as Array<{ id: string; key: string }>;
  for (const row of rows) {
    if (LEGACY_RAW_KEY_PATTERN.test(row.key)) {
      db.prepare("UPDATE api_keys SET key = ?, keyPreview = ? WHERE id = ?")
        .run(hashToken(row.key), maskKey(row.key), row.id);
    }
  }
}

export function runMigrations(db: Database.Database): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      credits INTEGER NOT NULL DEFAULT 0,
      createdAt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      url TEXT NOT NULL,
      authHeader TEXT,
      status TEXT NOT NULL,
      score INTEGER,
      severity TEXT,
      findings TEXT,
      aiSummary TEXT,
      error TEXT,
      createdAt TEXT NOT NULL,
      completedAt TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(userId);
    CREATE TABLE IF NOT EXISTS transactions (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      amount INTEGER NOT NULL,
      type TEXT NOT NULL,
      stripeSessionId TEXT,
      createdAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(userId);
    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      key TEXT UNIQUE NOT NULL,
      credits INTEGER NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1,
      createdAt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS domain_verifications (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      domain TEXT NOT NULL,
      token TEXT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 0,
      createdAt TEXT NOT NULL,
      verifiedAt TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_domain_verif_user_domain ON domain_verifications(userId, domain);
    CREATE INDEX IF NOT EXISTS idx_keys_user ON api_keys(userId);
    CREATE TABLE IF NOT EXISTS suppressions (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      targetUrl TEXT NOT NULL,
      findingTitle TEXT NOT NULL,
      reason TEXT,
      createdAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_supp_user ON suppressions(userId);
    CREATE TABLE IF NOT EXISTS monitored_targets (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      url TEXT NOT NULL,
      frequencyDays INTEGER NOT NULL,
      scheduleString TEXT,
      lastScannedAt TEXT,
      nextScanAt TEXT,
      createdAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_mon_user ON monitored_targets(userId);
    -- One-time sign-in codes. See server/loginCode.ts for why a six-digit
    -- secret needs a different shape from the 32-byte tokens elsewhere.
    --
    -- codeHash is deliberately NOT the primary key and NOT unique, unlike
    -- login_tokens.tokenHash: two people can legitimately hold the same
    -- six-digit code at the same time, and a uniqueness constraint would make
    -- the second person's sign-in fail at random. It is also why lookup is by
    -- (email, codeHash) and never by codeHash alone.
    -- Addresses we must stop mailing, fed by Resend's bounce and complaint
    -- webhooks. Repeatedly mailing a dead address, or someone who pressed
    -- "spam", erodes the sender reputation that decides whether the mail people
    -- DO want reaches the inbox — which now includes sign-in codes.
    --
    -- scope is the part that is easy to get wrong:
    --   'all'  the mailbox does not exist (hard bounce) — everything stops.
    --   'bulk' the person marked mail as spam — digests stop, but ACCOUNT mail
    --          does not. A sign-in code is something their own action just
    --          asked for, and suppressing it would lock them out of their
    --          account over a complaint about a digest.
    -- Soft bounces are deliberately not recorded: a full mailbox clears itself.
    CREATE TABLE IF NOT EXISTS email_suppressions (
      email     TEXT PRIMARY KEY,
      scope     TEXT NOT NULL,
      reason    TEXT NOT NULL,
      detail    TEXT,
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_codes (
      id         TEXT PRIMARY KEY,
      email      TEXT NOT NULL,
      codeHash   TEXT NOT NULL,
      attempts   INTEGER NOT NULL DEFAULT 0,
      expiresAt  TEXT NOT NULL,
      consumedAt TEXT,
      createdAt  TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_login_codes_email ON login_codes(email, createdAt);
    CREATE TABLE IF NOT EXISTS login_tokens (
      tokenHash TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      expiresAt TEXT NOT NULL,
      consumedAt TEXT,
      createdAt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      tokenHash TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      expiresAt TEXT NOT NULL,
      createdAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(userId);
    -- Shared rate-limit counters. Only used when a networked database backs the
    -- app (see DbRateLimitStore): with more than one instance the in-memory
    -- store gives each replica its own buckets, so the effective limit becomes
    -- N x max. Rows are transient and pruned on write; nothing here is durable
    -- state anyone reads back.
    CREATE TABLE IF NOT EXISTS rate_limit_hits (
      bucketKey TEXT NOT NULL,
      hitAt INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_limit_hits_key ON rate_limit_hits(bucketKey, hitAt);
    -- Live scan ticker feed. Only used when a networked database backs the app:
    -- the scan runs on ONE instance and holds its events in memory, but the
    -- client's poll can land on ANY instance, which would then see no stream and
    -- report an empty feed. Rows are transient and swept once the scan is done.
    CREATE TABLE IF NOT EXISTS scan_events (
      scanId  TEXT NOT NULL,
      seq     INTEGER NOT NULL,
      ts      INTEGER NOT NULL,
      channel TEXT NOT NULL,
      text    TEXT NOT NULL,
      PRIMARY KEY (scanId, seq)
    );
    CREATE INDEX IF NOT EXISTS idx_scan_events_scan ON scan_events(scanId, seq);
    CREATE TABLE IF NOT EXISTS oob_tokens (
      token TEXT PRIMARY KEY,
      scanId TEXT,
      createdAt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oob_events (
      id TEXT PRIMARY KEY,
      token TEXT NOT NULL,
      method TEXT NOT NULL,
      sourceIp TEXT NOT NULL,
      path TEXT NOT NULL,
      userAgent TEXT,
      receivedAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_oob_events_token ON oob_events(token);
    CREATE TABLE IF NOT EXISTS nmap_scans (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      url TEXT NOT NULL,
      resolvedIp TEXT,
      status TEXT NOT NULL,
      nmapVersion TEXT,
      result TEXT,
      rawXml TEXT,
      error TEXT,
      createdAt TEXT NOT NULL,
      startedAt TEXT,
      completedAt TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_nmap_scans_user ON nmap_scans(userId);
    CREATE TABLE IF NOT EXISTS autofix_sessions (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      targetUrl TEXT NOT NULL,
      findingTitle TEXT NOT NULL,
      findingCategory TEXT NOT NULL,
      status TEXT NOT NULL,
      turns INTEGER NOT NULL DEFAULT 0,
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_autofix_sessions_user ON autofix_sessions(userId);
  `);

  // Additive column migrations (safe across existing databases).
  addColumnIfMissing(db, "users", "notifyWebhook", "TEXT");
  addColumnIfMissing(db, "users", "deepseekApiKey", "TEXT");
  // Opt-in weekly monitoring digest email + when the last one was sent.
  addColumnIfMissing(db, "users", "emailDigest", "INTEGER NOT NULL DEFAULT 0");
  addColumnIfMissing(db, "users", "lastDigestAt", "TEXT");
  addColumnIfMissing(db, "api_keys", "keyPreview", "TEXT");
  // Liveness lease for a scan in flight. Refreshed by whichever process owns
  // the scan, so crash recovery can tell a scan abandoned by a dead process
  // from one another LIVE instance is still running. Without it, recovery
  // fails every in-flight scan on every boot — fine on one instance, fatal
  // with several, where any replica restarting would kill the whole fleet's
  // work. NULL means no owner has claimed it since the column was added.
  addColumnIfMissing(db, "scans", "heartbeatAt", "TEXT");
  // The queued job's parameters, so ANY worker can run the scan rather than
  // only the process that accepted the request. Deliberately holds just the
  // two booleans: bolaIdentities and loginCredentials are real credentials, and
  // a scan carrying them is never queued — see enqueueScanJob. dbCrypto can now
  // seal a secret at rest (sealSecret/openSecret, used for the per-user DeepSeek
  // key), but scan credentials deliberately still never touch the database at
  // all: not writing them is a stronger guarantee than writing them encrypted.
  addColumnIfMissing(db, "scans", "jobParams", "TEXT");
  // Short-lived tick lease so only one instance processes a due monitored
  // target. Deliberately NOT nextRun: the scheduling column carries real
  // semantics (no credits retries next tick, an unsafe URL defers a full
  // cadence) and claiming through it would destroy them.
  addColumnIfMissing(db, "monitored_targets", "claimedAt", "TEXT");

  addColumnIfMissing(db, "scans", "aiReasoning", "TEXT");
  addColumnIfMissing(db, "scans", "narrationLog", "TEXT");
  addColumnIfMissing(db, "scans", "executiveBreakdown", "TEXT");
  addColumnIfMissing(db, "scans", "evidence", "TEXT");
  // Public shareable-report token. Nullable; SQLite lets a UNIQUE index hold many
  // NULLs, so only issued (non-null) tokens must be unique — an unshared scan
  // simply has none. A scan is shared only while this is set; revoking clears it.
  addColumnIfMissing(db, "scans", "shareToken", "TEXT");
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_scans_share ON scans(shareToken)");
  addColumnIfMissing(db, "domain_verifications", "method", "TEXT");
  addColumnIfMissing(db, "domain_verifications", "attestation", "TEXT");
  addColumnIfMissing(db, "monitored_targets", "scanHour", "INTEGER");
  addColumnIfMissing(db, "monitored_targets", "scanMinute", "INTEGER");
  addColumnIfMissing(db, "monitored_targets", "scanWeekday", "INTEGER");
  addColumnIfMissing(db, "monitored_targets", "lastError", "TEXT");
  addColumnIfMissing(db, "monitored_targets", "paused", "INTEGER NOT NULL DEFAULT 0");
  // nmap scan depth: 0 = fast (top 1000 ports, the default), 1 = deep (all
  // 65535). Added after launch; existing rows default to fast.
  addColumnIfMissing(db, "nmap_scans", "deep", "INTEGER NOT NULL DEFAULT 0");
  // Liveness lease for an nmap scan, same contract as scans.heartbeatAt: nmap
  // runs on whichever replica accepted the request, so recovery must only fail
  // scans whose owning process has stopped refreshing this.
  addColumnIfMissing(db, "nmap_scans", "heartbeatAt", "TEXT");
  migrateLegacyPlaintextApiKeys(db);

  // Self-attestation ('method' = 'attestation') used to grant the same active-probe
  // access as real DNS/file proof with no technical verification. That path has been
  // removed; revoke any domain this trusted on attestation alone so active probing
  // requires real DNS/file proof for every user, including ones verified before this change.
  db.prepare("UPDATE domain_verifications SET verified = 0 WHERE method = 'attestation'").run();
}
