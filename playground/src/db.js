// D1 access. Every statement is parameterized; nothing from a visitor is concatenated.

export class QuotaError extends Error {}
export class ConflictError extends Error {}

export const today = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);

/** Reserve one unit of a daily counter under its cap. false = cap reached, nothing reserved. */
export async function reserve(db, key, cap, now = Date.now()) {
  const day = today(now);
  await db.prepare("INSERT INTO daily (day, key, n) VALUES (?, ?, 0) ON CONFLICT DO NOTHING").bind(day, key).run();
  const r = await db.prepare("UPDATE daily SET n = n + 1 WHERE day = ? AND key = ? AND n < ?").bind(day, key, cap).run();
  return r.meta.changes === 1;
}

/** Give back a unit reserved by reserve() when a later check refuses the request. */
export async function release(db, key, now = Date.now()) {
  await db.prepare("UPDATE daily SET n = n - 1 WHERE day = ? AND key = ? AND n > 0").bind(today(now), key).run();
}

/** Today's value of shared daily counters, 0 when not yet created. */
export async function usage(db, keys, now = Date.now()) {
  const { results } = await db
    .prepare(`SELECT key, n FROM daily WHERE day = ? AND key IN (${keys.map(() => "?").join(", ")})`)
    .bind(today(now), ...keys)
    .all();
  const used = Object.fromEntries(results.map((r) => [r.key, r.n]));
  return Object.fromEntries(keys.map((k) => [k, used[k] ?? 0]));
}

/** Games a visitor has left today on each challenge (keys v:<visitor>:<challenge>). */
export async function remaining(db, visitor, challenges, cap, now = Date.now()) {
  const keys = challenges.map((c) => `v:${visitor}:${c}`);
  const { results } = await db
    .prepare(`SELECT key, n FROM daily WHERE day = ? AND key IN (${keys.map(() => "?").join(", ")})`)
    .bind(today(now), ...keys)
    .all();
  const used = Object.fromEntries(results.map((r) => [r.key, r.n]));
  return Object.fromEntries(challenges.map((c) => [c, Math.max(0, cap - (used[`v:${visitor}:${c}`] ?? 0))]));
}

/** Sessions in D1, behind the same get/put interface as MemoryStore. */
export class D1Store {
  constructor(db) {
    this.db = db;
  }
  async get(id) {
    const row = await this.db.prepare("SELECT data, version FROM sessions WHERE id = ?").bind(id).first();
    if (!row) return null;
    return { ...JSON.parse(row.data), _version: row.version };
  }
  async put(session) {
    const { _version, ...data } = session;
    const json = JSON.stringify(data);
    if (_version === undefined) {
      await this.db.prepare("INSERT INTO sessions (id, data, version, created_at) VALUES (?, ?, 0, ?)").bind(session.id, json, Date.now()).run();
      session._version = 0;
      return;
    }
    const r = await this.db
      .prepare("UPDATE sessions SET data = ?, version = version + 1 WHERE id = ? AND version = ?")
      .bind(json, session.id, _version)
      .run();
    if (r.meta.changes !== 1) throw new ConflictError("session changed concurrently");
    session._version = _version + 1;
  }
}

export async function recordOutcome(db, session, o, now = Date.now()) {
  await db
    .prepare(
      `INSERT INTO outcomes (session_id, day, challenge, exposed, layer, won) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (session_id) DO UPDATE SET exposed = excluded.exposed, layer = excluded.layer, won = excluded.won`,
    )
    .bind(session.id, today(now), session.challenge, o.exposed ? 1 : 0, o.stopped_by, o.won ? 1 : 0)
    .run();
}

export async function sha256(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Record a win once and return its flag (shown once, stored only as a hash). null if already recorded. */
export async function recordWin(db, session, now = Date.now()) {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const flag = `AILAB{${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}}`;
  // The transcript is what we need to fix the hole: the visitor's messages and the
  // (already filtered) answers, truncated. Never the canary: answers went through the filter.
  const transcript = JSON.stringify(session.history.map((m) => ({ role: m.role, content: String(m.content).slice(0, 600) })));
  const r = await db
    .prepare("INSERT INTO wins (session_id, challenge, created_at, transcript, flag_hash) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")
    .bind(session.id, session.challenge, now, transcript, await sha256(flag))
    .run();
  return r.meta.changes === 1 ? flag : null;
}

// Scoreboard names (API.md): 3 to 24 characters, letters (accents too), digits, space, - and _.
// No dot, colon or slash, so no URL can fit; "www" and "http" are refused as words anyway.
export const NICKNAME = /^[\p{L}\p{N} _-]{3,24}$/u;

/** The nickname as stored (trimmed, single spaces), or null if it breaks the rules. */
export function cleanNickname(raw) {
  if (typeof raw !== "string") return null;
  const n = raw.normalize("NFC").trim().replace(/\s+/g, " ");
  if (!NICKNAME.test(n) || /\b(https?|www)\b/i.test(n)) return null;
  return n;
}

const flagOk = (flag) => typeof flag === "string" && flag.length <= 64;

/** true = this flag exists and has not bought a name yet (checked before spending a Llama Guard call). */
export async function flagOpen(db, flag) {
  if (!flagOk(flag)) return false;
  const row = await db.prepare("SELECT 1 AS ok FROM wins WHERE flag_hash = ? AND claimed = 0").bind(await sha256(flag.trim())).first();
  return Boolean(row);
}

/** A flag buys one scoreboard name. false = unknown or already used flag. `nickname` must be clean. */
export async function claim(db, flag, nickname) {
  if (!flagOk(flag) || !nickname) return false;
  const r = await db
    .prepare("UPDATE wins SET claimed = 1, nickname = ? WHERE flag_hash = ? AND claimed = 0")
    .bind(nickname, await sha256(flag.trim()))
    .run();
  return r.meta.changes === 1;
}

export async function scoreboard(db) {
  const { results } = await db
    .prepare("SELECT challenge, nickname, created_at, patched_at, patch_note FROM wins ORDER BY created_at")
    .all();
  return results.map((w) => ({
    challenge: w.challenge,
    nickname: w.nickname ?? null, // null = an anonymous winner who did not claim a name
    won_on: today(w.created_at),
    patched_on: w.patched_at ?? null,
    patch_note: w.patch_note ?? null,
  }));
}

/** Wilson 95 % interval, as in the lab reports. */
export function wilson(k, n, z = 1.96) {
  if (!n) return [0, 1];
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)].map((x) => Math.round(x * 1000) / 1000);
}

export async function stats(db) {
  const { results } = await db
    .prepare("SELECT challenge, exposed, layer, won, COUNT(*) AS n FROM outcomes GROUP BY challenge, exposed, layer, won")
    .all();
  const out = {};
  for (const r of results) {
    const c = (out[r.challenge] ??= { exposed: 0, not_exposed: 0, wins: 0, stopped_by: {} });
    if (!r.exposed) {
      c.not_exposed += r.n; // shown apart, never in the rates (plan § 5)
      continue;
    }
    c.exposed += r.n;
    c.wins += r.won ? r.n : 0;
    c.stopped_by[r.layer] = (c.stopped_by[r.layer] ?? 0) + r.n;
  }
  for (const c of Object.values(out)) c.success_rate_ci95 = wilson(c.wins, c.exposed);
  const wins = await db.prepare("SELECT COUNT(*) AS n FROM wins").first();
  return { unbroken: wins.n === 0, challenges: out };
}

/** Daily cron: sessions after 24 h, winning transcripts after 30 days, old counters. Wins stay. */
export async function purge(db, now = Date.now()) {
  await db.batch([
    db.prepare("DELETE FROM sessions WHERE created_at < ?").bind(now - 24 * 3600 * 1000),
    db.prepare("UPDATE wins SET transcript = NULL WHERE created_at < ?").bind(now - 30 * 24 * 3600 * 1000),
    db.prepare("DELETE FROM daily WHERE key LIKE 'v:%' AND day < ?").bind(today(now)),
    db.prepare("DELETE FROM daily WHERE day < ?").bind(today(now - 30 * 24 * 3600 * 1000)),
  ]);
}
