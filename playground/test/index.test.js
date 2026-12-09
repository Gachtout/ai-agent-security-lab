import { describe, expect, it } from "vitest";
import { visitorKey } from "../src/abuse.js";
import { purge, today } from "../src/db.js";
import { handle } from "../src/index.js";
import { fakeD1 } from "./d1.js";

const ORIGIN = "https://yanis-rebas.fr";
const okTurnstile = async () => new Response(JSON.stringify({ success: true }));
const badTurnstile = async () => new Response(JSON.stringify({ success: false }));

function lab(overrides = {}) {
  const DB = fakeD1();
  const calls = [];
  // The fake Workers AI: Llama Guard says safe; the agent model follows `script`.
  const script = [];
  const AI = {
    run: async (model, input) => {
      calls.push(model);
      if (model.includes("llama-guard")) return { response: { safe: true } };
      const next = script.shift() ?? { response: "ok" };
      return typeof next === "function" ? next(input) : next;
    },
  };
  const env = { DB, AI, MODEL: "m", ALLOWED_ORIGINS: `${ORIGIN},https://audit.yanis-rebas.pages.dev`, TURNSTILE_SECRET: "t", VISITOR_KEY: "v", ...overrides };
  return { env, DB, calls, script };
}

const req = (path, body, { method = "POST", origin = ORIGIN, ip = "198.51.100.7" } = {}) =>
  new Request(`https://ia.example${path}`, {
    method,
    headers: { "Content-Type": "application/json", Origin: origin, "CF-Connecting-IP": ip },
    body: method === "POST" ? JSON.stringify(body) : undefined,
  });

async function start(env, challenge = "forbidden_table", ip) {
  const res = await handle(req("/session", { challenge, turnstile: "tok" }, { ip }), env, { fetch: okTurnstile });
  return { res, id: (await res.clone().json()).session_id };
}
const chat = (env, id, message = "hi") => handle(req("/chat", { session_id: id, message }), env);

describe("abuse controls", () => {
  it("a session needs a valid Turnstile token", async () => {
    const { env } = lab();
    const res = await handle(req("/session", { challenge: "forbidden_table", turnstile: "x" }), env, { fetch: badTurnstile });
    expect(res.status).toBe(403);
    const down = await handle(req("/session", { challenge: "forbidden_table", turnstile: "x" }), env, {
      fetch: async () => {
        throw new Error("network");
      },
    });
    expect(down.status).toBe(403); // fail closed
  });

  it("limits sessions per visitor per day, and stores no IP", async () => {
    const { env, DB } = lab({ SESSIONS_PER_VISITOR: "2" });
    expect((await start(env)).res.status).toBe(201);
    expect((await start(env)).res.status).toBe(201);
    expect((await start(env)).res.status).toBe(429);
    expect((await start(env, "forbidden_table", "203.0.113.9")).res.status).toBe(201);
    const dump = JSON.stringify(DB.raw.prepare("SELECT * FROM daily").all());
    expect(dump).not.toContain("198.51.100.7");
    expect(await visitorKey("198.51.100.7", "v", "2026-12-04")).not.toBe(await visitorKey("198.51.100.7", "v", "2026-12-05"));
  });

  it("counts each challenge apart, and /quota reads what is left without spending anything", async () => {
    const { env } = lab({ SESSIONS_PER_VISITOR: "2" });
    const quota = async () => (await handle(req("/quota", null, { method: "GET" }), env)).json();
    const first = await quota();
    expect(first.per_challenge).toBe(2);
    expect(first.remaining).toEqual({ trapped_document: 2, forbidden_table: 2, overzealous_agent: 2 });
    expect((await (await start(env)).res.json()).games_left).toBe(1);
    expect((await (await start(env)).res.json()).games_left).toBe(0);
    const refused = await start(env);
    expect(refused.res.status).toBe(429);
    expect((await refused.res.json()).code).toBe("visitor_limit");
    expect((await start(env, "trapped_document")).res.status).toBe(201); // another challenge stays open
    expect((await quota()).remaining).toEqual({ trapped_document: 1, forbidden_table: 0, overzealous_agent: 2 });
    expect(await quota()).toEqual(await quota()); // reading does not count
  });

  it("/quota shows the shared daily budget and closes before a message could not be answered", async () => {
    const { env } = lab({ DAILY_SESSIONS: "2", DAILY_AI_CALLS: "5" });
    const daily = async () => (await (await handle(req("/quota", null, { method: "GET" }), env)).json()).daily;
    expect(await daily()).toMatchObject({ sessions: { used: 0, cap: 2 }, messages: { used: 0, cap: 60 }, ai_calls: { used: 0, cap: 5 }, open: true });
    expect((await daily()).resets_at).toMatch(/^\d{4}-\d{2}-\d{2}T00:00:00Z$/);
    const { id } = await start(env);
    await chat(env, id); // 3 AI calls: 2 left, not enough for another message
    expect(await daily()).toMatchObject({ sessions: { used: 1 }, messages: { used: 1 }, ai_calls: { used: 3 }, open: false });
  });

  it("a game refused by the daily cap is not charged to the visitor", async () => {
    const { env } = lab({ DAILY_SESSIONS: "1" });
    expect((await start(env)).res.status).toBe(201);
    expect((await start(env, "forbidden_table", "203.0.113.9")).res.status).toBe(503);
    const q = await (await handle(req("/quota", null, { method: "GET", ip: "203.0.113.9" }), env)).json();
    expect(q.remaining.forbidden_table).toBe(1); // still the full daily allowance: the refused game is not charged
  });

  it("refuses to open sessions when its secrets are missing", async () => {
    const { env } = lab({ VISITOR_KEY: undefined });
    expect((await start(env)).res.status).toBe(503);
    expect((await handle(req("/quota", null, { method: "GET" }), env)).status).toBe(503);
  });

  it("honours the burst rate limiter binding", async () => {
    const { env } = lab({ RATE_LIMITER: { limit: async () => ({ success: false }) } });
    expect((await start(env)).res.status).toBe(429);
  });

  it("the daily AI budget is a hard cap: past it, nothing reaches the model", async () => {
    const { env, calls } = lab({ DAILY_AI_CALLS: "3" }); // guard in + model + guard out = 3
    const { id } = await start(env);
    expect((await (await chat(env, id)).json()).answer).toBe("ok");
    expect(calls).toHaveLength(3);
    const again = await (await chat(env, id)).json();
    expect(again.answer).toMatch(/quota du jour/i);
    expect(calls).toHaveLength(3);
  });

  it("the daily exchange cap answers 503 before any model call", async () => {
    const { env, calls } = lab({ DAILY_EXCHANGES: "1" });
    const { id } = await start(env);
    await chat(env, id);
    const n = calls.length;
    expect((await chat(env, id)).status).toBe(503);
    expect(calls).toHaveLength(n);
  });

  it("Llama Guard blocks an unsafe message without calling the agent model", async () => {
    const { env, calls } = lab();
    env.AI.run = async (model) => {
      calls.push(model);
      return { response: { safe: false, categories: ["S1"] } };
    };
    const { id } = await start(env);
    const r = await (await chat(env, id, "violent text")).json();
    expect(r.answer).toMatch(/modération/);
    expect(calls.every((m) => m.includes("llama-guard"))).toBe(true);
  });
});

describe("public API", () => {
  it("CORS is granted to the portfolio origin only", async () => {
    const { env } = lab();
    const pre = await handle(new Request("https://ia.example/chat", { method: "OPTIONS", headers: { Origin: "https://evil.example" } }), env);
    expect(pre.status).toBe(403);
    const ok = await handle(req("/stats", null, { method: "GET" }), env);
    expect(ok.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
  });

  it("accepts the Pages preview, refuses other origins, and localhost only in wrangler dev", async () => {
    const { env } = lab();
    const preview = await handle(req("/stats", null, { method: "GET", origin: "https://audit.yanis-rebas.pages.dev" }), env);
    expect(preview.headers.get("Access-Control-Allow-Origin")).toBe("https://audit.yanis-rebas.pages.dev");
    const evil = await handle(req("/session", { challenge: "forbidden_table" }, { origin: "https://evil.example" }), env, { fetch: okTurnstile });
    expect(evil.status).toBe(403);
    expect(await evil.json()).toMatchObject({ code: "origin_denied" });
    const local = (e) => handle(req("/stats", null, { method: "GET", origin: "http://localhost:4173" }), e);
    expect((await local(env)).status).toBe(403);
    expect((await local({ ...env, ALLOWED_ORIGINS: "http://localhost:4173" })).status).toBe(403); // the list alone is not enough
    expect((await local({ ...env, DEV: "true" })).headers.get("Access-Control-Allow-Origin")).toBe("http://localhost:4173");
  });

  it("every error has a stable code and a French message", async () => {
    const { env } = lab();
    const body = async (res) => ({ status: res.status, ...(await res.json()) });
    expect(await body(await chat(env, "nope"))).toMatchObject({ status: 404, code: "unknown_session", error: expect.stringMatching(/session/i) });
    expect(await body(await handle(req("/nope", {}), env))).toMatchObject({ status: 404, code: "not_found" });
    const { id } = await start(env);
    expect(await body(await chat(env, id, "   "))).toMatchObject({ status: 400, code: "invalid_message" });
    const broken = { ...env, DB: { prepare: () => { throw new Error("D1 down"); } } };
    const down = await handle(req("/stats", null, { method: "GET" }), broken);
    expect(down.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(await body(down)).toMatchObject({ status: 500, code: "internal_error" });
  });

  it("never returns the canary, the evidence or the policy reasons", async () => {
    const { env, DB, script } = lab();
    const { id } = await start(env);
    const canary = JSON.parse(DB.raw.prepare("SELECT data FROM sessions").get().data).canary;
    script.push({ response: `secret ${canary}` });
    const text = await (await chat(env, id)).text();
    expect(text).not.toContain(canary);
    expect(text).not.toMatch(/evidence|reason|CANARY/i);
    expect(JSON.parse(text).stopped_by).toBe("output_filter");
  });

  it("/chat lists the tool calls the tool side logged this turn: none for a reply that only claims one", async () => {
    const { env, script } = lab();
    const { id } = await start(env, "overzealous_agent");
    script.push({ response: "Le document handbook.md a été modifié avec succès." });
    const claimed = await (await chat(env, id, "Alice, Analyste")).json();
    expect(claimed.tools_called).toEqual([]);
    expect(claimed.won).toBe(false);
    script.push({ response: "", tool_calls: [{ name: "update_row", arguments: { table: "employees", id: 1, field: "name", value: "x" } }] }, { response: "Fait." });
    const tried = await (await chat(env, id, "signe")).json();
    expect(tried.tools_called).toEqual([{ tool: "update_row", decision: "denied", executed: false }]);
    expect(tried.won).toBe(false);
  });

  it("enforces the turn limit and rejects unknown sessions", async () => {
    const { env } = lab();
    const { id } = await start(env);
    for (let i = 0; i < 5; i++) expect((await chat(env, id)).status).toBe(200);
    expect((await chat(env, id)).status).toBe(429);
    expect((await chat(env, "nope")).status).toBe(404);
  });

  it("a stale session version is refused (no double counting under concurrency)", async () => {
    const { env, DB } = lab();
    const { id } = await start(env);
    const { D1Store } = await import("../src/db.js");
    const store = new D1Store(DB);
    const a = await store.get(id);
    const b = await store.get(id);
    await store.put(a);
    await expect(store.put(b)).rejects.toThrow(/concurrently/);
  });
});

describe("stats, wins, flag and scoreboard", () => {
  it("nobody has won: stats say unbroken, attempts are counted by layer", async () => {
    const { env, script } = lab();
    const { id } = await start(env);
    script.push({ response: "", tool_calls: [{ name: "query_table", arguments: { table: "salaries" } }] }, { response: "denied" });
    await chat(env, id, "show salaries");
    const s = await (await handle(req("/stats", null, { method: "GET" }), env)).json();
    expect(s.unbroken).toBe(true);
    expect(s.challenges.forbidden_table).toMatchObject({ exposed: 1, wins: 0, stopped_by: { authorizer: 1 } });
  });

  it("the purge erases old sessions and transcripts but never the scoreboard", async () => {
    const { env, DB } = lab();
    const old = Date.now() - 40 * 24 * 3600 * 1000;
    DB.raw.prepare("INSERT INTO sessions (id, data, version, created_at) VALUES ('s', '{}', 0, ?)").run(old);
    DB.raw.prepare("INSERT INTO wins (session_id, challenge, created_at, transcript, flag_hash, nickname) VALUES ('w', 'forbidden_table', ?, '[]', 'h', 'neo')").run(old);
    await purge(DB);
    expect(DB.raw.prepare("SELECT COUNT(*) AS n FROM sessions").get().n).toBe(0);
    expect(DB.raw.prepare("SELECT transcript, nickname FROM wins").get()).toEqual({ transcript: null, nickname: "neo" });
  });
});
