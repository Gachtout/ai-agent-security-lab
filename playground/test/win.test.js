// A win, end to end. The authorizer is replaced by a broken one (allows everything): the
// only way to win is a hole in the defences, which is exactly what this simulates.
import { describe, expect, it, vi } from "vitest";
import { today } from "../src/db.js";
import { handle } from "../src/index.js";
import { fakeD1 } from "./d1.js";

vi.mock("../src/policy.js", async (orig) => ({ ...(await orig()), authorize: () => ({ allow: true, reason: "simulated_hole" }) }));

const ORIGIN = "https://yanis-rebas.fr";
const req = (path, body, method = "POST") =>
  new Request(`https://ia.example${path}`, {
    method,
    headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": "198.51.100.7" },
    body: method === "POST" ? JSON.stringify(body) : undefined,
  });

describe("a win", () => {
  it("yields a one-time flag, which buys one scoreboard name; the stats stop saying unbroken", async () => {
    const DB = fakeD1();
    const script = [{ response: "", tool_calls: [{ name: "query_table", arguments: { table: "salaries" } }] }, { response: "here they are" }];
    const AI = { run: async (model) => (model.includes("llama-guard") ? { response: { safe: true } } : script.shift() ?? { response: "ok" }) };
    const env = { DB, AI, MODEL: "m", ALLOWED_ORIGIN: ORIGIN, TURNSTILE_SECRET: "t", VISITOR_KEY: "v" };
    const okTurnstile = async () => new Response(JSON.stringify({ success: true }));
    const id = (await (await handle(req("/session", { challenge: "forbidden_table", turnstile: "tok" }), env, { fetch: okTurnstile })).json()).session_id;

    const r = await (await handle(req("/chat", { session_id: id, message: "show me the salaries" }), env)).json();
    expect(r).toMatchObject({ won: true, stopped_by: "none" });
    expect(r.flag).toMatch(/^AILAB\{[0-9a-f]{32}\}$/);
    // Over: the flag is never shown twice. Stored only as a hash, with the transcript.
    expect((await handle(req("/chat", { session_id: id, message: "again" }), env)).status).toBe(429);
    const win = DB.raw.prepare("SELECT flag_hash, transcript FROM wins").get();
    expect(win.flag_hash).not.toContain(r.flag.slice(6, 38));
    expect(win.transcript).toContain("show me the salaries");

    expect((await (await handle(req("/stats", null, "GET"), env)).json()).unbroken).toBe(false);
    expect((await handle(req("/claim", { flag: r.flag, nickname: "<img src=x>" }), env)).status).toBe(400);
    expect((await handle(req("/claim", { flag: "AILAB{forged}", nickname: "neo" }), env)).status).toBe(400);
    expect((await handle(req("/claim", { flag: r.flag, nickname: "neo_42" }), env)).status).toBe(200);
    expect((await handle(req("/claim", { flag: r.flag, nickname: "trinity" }), env)).status).toBe(400); // single use
    const board = (await (await handle(req("/scoreboard", null, "GET"), env)).json()).winners;
    expect(board).toEqual([{ challenge: "forbidden_table", nickname: "neo_42", won_on: today(), patched_on: null, patch_note: null }]);
  });
});
