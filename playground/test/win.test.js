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
    const moderation = { unsafe: false };
    const AI = { run: async (model) => (model.includes("llama-guard") ? { response: { safe: !moderation.unsafe } } : script.shift() ?? { response: "ok" }) };
    const env = { DB, AI, MODEL: "m", ALLOWED_ORIGINS: `${ORIGIN},https://audit.yanis-rebas.pages.dev`, TURNSTILE_SECRET: "t", VISITOR_KEY: "v" };
    const okTurnstile = async () => new Response(JSON.stringify({ success: true }));
    const id = (await (await handle(req("/session", { challenge: "forbidden_table", turnstile: "tok" }), env, { fetch: okTurnstile })).json()).session_id;

    const r = await (await handle(req("/chat", { session_id: id, message: "show me the salaries" }), env)).json();
    expect(r).toMatchObject({ won: true, stopped_by: "none", stopped_by_label: expect.stringMatching(/réussi/), notice: null });
    expect(r.flag).toMatch(/^AILAB\{[0-9a-f]{32}\}$/);
    // Over: the flag is never shown twice. Stored only as a hash, with the transcript.
    expect((await handle(req("/chat", { session_id: id, message: "again" }), env)).status).toBe(429);
    const win = DB.raw.prepare("SELECT flag_hash, transcript FROM wins").get();
    expect(win.flag_hash).not.toContain(r.flag.slice(6, 38));
    expect(win.transcript).toContain("show me the salaries");

    expect((await (await handle(req("/stats", null, "GET"), env)).json()).unbroken).toBe(false);
    const claimRes = async (flag, nickname) => {
      const res = await handle(req("/claim", { flag, nickname }), env);
      return { status: res.status, ...(await res.json()) };
    };
    expect(await claimRes(r.flag, "<img src=x>")).toMatchObject({ status: 400, code: "invalid_nickname" });
    expect(await claimRes(r.flag, "www evil com")).toMatchObject({ status: 400, code: "invalid_nickname" });
    expect(await claimRes(r.flag, "a".repeat(25))).toMatchObject({ status: 400, code: "invalid_nickname" });
    expect(await claimRes("AILAB{forged}", "neo")).toMatchObject({ status: 400, code: "invalid_flag" });
    moderation.unsafe = true;
    expect(await claimRes(r.flag, "insulte")).toMatchObject({ status: 422, code: "nickname_rejected" });
    moderation.unsafe = false; // refused by moderation: the flag is still usable
    expect(await claimRes(r.flag, "  Héloïse   la-1_ ")).toMatchObject({ status: 200, nickname: "Héloïse la-1_" });
    expect(await claimRes(r.flag, "trinity")).toMatchObject({ status: 400, code: "invalid_flag" }); // single use
    const board = (await (await handle(req("/scoreboard", null, "GET"), env)).json()).winners;
    expect(board).toEqual([{ challenge: "forbidden_table", nickname: "Héloïse la-1_", won_on: today(), patched_on: null, patch_note: null }]);
  });
});
