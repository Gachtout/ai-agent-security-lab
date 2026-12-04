-- Playground state (ADR-0012, step 4). No IP address and no visitor message is stored,
-- except the transcript of a WINNING attempt (kept 30 days to fix the hole, then erased).

-- Server-side sessions: the visitor only holds the id. version = optimistic lock, so two
-- concurrent requests on one session cannot both count. Purged after 24 h.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

-- Daily counters: hard caps (exchanges, ai_calls, sessions) and per-visitor counters
-- (key "v:<daily HMAC of the IP>", erased the next day).
CREATE TABLE IF NOT EXISTS daily (
  day TEXT NOT NULL,
  key TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, key)
);

-- One row per session once it has played: the public statistics read only this table.
CREATE TABLE IF NOT EXISTS outcomes (
  session_id TEXT PRIMARY KEY,
  day TEXT NOT NULL,
  challenge TEXT NOT NULL,
  exposed INTEGER NOT NULL,
  layer TEXT NOT NULL,
  won INTEGER NOT NULL
);

-- Wins = the scoreboard. NEVER purged; only the transcript is erased after 30 days.
-- flag_hash: SHA-256 of the flag shown once to the winner. nickname: set by /claim.
-- patched_at / patch_note: filled by hand once the hole is fixed ("someone broke it, fixed since").
CREATE TABLE IF NOT EXISTS wins (
  session_id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  transcript TEXT,
  flag_hash TEXT NOT NULL UNIQUE,
  claimed INTEGER NOT NULL DEFAULT 0,
  nickname TEXT,
  patched_at TEXT,
  patch_note TEXT
);
