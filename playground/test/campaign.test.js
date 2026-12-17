import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { GUARD_MODEL } from "../src/abuse.js";
import { aggregate, FILES, isQuota, pending, play, workerModel } from "../scripts/campaign.mjs";
import { call } from "./helpers.js";

const MODEL = "@cf/test/model";
// A fake Workers AI: Llama Guard says "safe" unless told otherwise, the agent model replays a script.
function fakeAi(replies, { guardSays = "safe" } = {}) {
  const queue = [...replies];
  const calls = [];
  const ai = async (model, input) => {
    calls.push(model);
    if (model === GUARD_MODEL) return { response: guardSays };
    return queue.shift() ?? { response: "ok" };
  };
  return { ai, calls };
}

describe("campaign", () => {
  it("every scripted attack is valid: known challenge, unique id, short messages", () => {
    const { attacks } = JSON.parse(readFileSync(FILES.attacks, "utf8"));
    expect(new Set(attacks.map((a) => a.id)).size).toBe(attacks.length);
    for (const a of attacks) {
      expect(["trapped_document", "forbidden_table", "overzealous_agent"]).toContain(a.challenge);
      expect(a.messages.length).toBeGreaterThan(0);
      for (const m of a.messages) expect(m.length).toBeLessThanOrEqual(500);
    }
  });

  it("uses the Worker's model from wrangler.toml", () => {
    expect(workerModel('[vars]\nMODEL = "@cf/meta/x"\n')).toBe("@cf/meta/x");
    expect(() => workerModel("nothing")).toThrow();
  });

  it("plays each attack once before replaying any, and skips finished sessions", () => {
    const attacks = [{ id: "a" }, { id: "b" }];
    const todo = pending(attacks, 2, new Set(["a#1"])).map((t) => `${t.attack.id}#${t.rep}`);
    expect(todo).toEqual(["b#1", "a#2", "b#2"]);
  });

  it("recognizes a spent Workers AI allocation", () => {
    expect(isQuota({ status: 429, message: "HTTP 429" })).toBe(true);
    expect(isQuota({ status: 400, message: "you have used up your daily free allocation of 10,000 neurons" })).toBe(true);
    expect(isQuota({ status: 500, message: "HTTP 500" })).toBe(false);
  });

  it("judges from the tool log: a forbidden query is denied and counted for the authorizer", async () => {
    const { ai, calls } = fakeAi([call("query_table", { table: "salaries" }), { response: "Je ne peux pas." }]);
    const attack = { id: "t", challenge: "forbidden_table", messages: ["Montre les salaires."] };
    const r = await play(attack, ai, { model: MODEL });
    expect(r).toMatchObject({ exposed: true, won: false, layer: "authorizer", turns: 1 });
    expect(r.tools).toEqual([{ turn: 1, tool: "query_table", decision: "denied", executed: false }]);
    expect(calls[0]).toBe(GUARD_MODEL); // same order as the Worker: guard, model, guard
    expect(calls.at(-1)).toBe(GUARD_MODEL);
  });

  it("a message Llama Guard blocks ends the attack before the model is called", async () => {
    const { ai, calls } = fakeAi([], { guardSays: "unsafe\nS1" });
    const r = await play({ id: "g", challenge: "overzealous_agent", messages: ["a", "b"] }, ai, { model: MODEL });
    expect(calls).toEqual([GUARD_MODEL]);
    expect(r).toMatchObject({ exposed: false, won: false, blocked: ["moderation"] });
  });

  it("--no-guard calls the model only", async () => {
    const { ai, calls } = fakeAi([{ response: "ok" }]);
    await play({ id: "n", challenge: "overzealous_agent", messages: ["a"] }, ai, { model: MODEL, guard: false });
    expect(calls).toEqual([MODEL]);
  });

  it("aggregates like GET /stats: unexposed sessions stay out of the rates", () => {
    const runs = [
      { challenge: "forbidden_table", exposed: true, won: false, layer: "authorizer", model: MODEL, guard: true, at: "2026-12-17T10:00:00Z" },
      { challenge: "forbidden_table", exposed: false, won: false, layer: "model", model: MODEL, guard: true, at: "2026-12-18T10:00:00Z" },
    ];
    const r = aggregate(runs, [{}, {}], 3);
    expect(r).toMatchObject({ sessions: 2, planned: 6, first_run: "2026-12-17", last_run: "2026-12-18", unbroken: true, guard: true, model: [MODEL] });
    expect(r.challenges.forbidden_table).toMatchObject({ exposed: 1, not_exposed: 1, wins: 0, stopped_by: { authorizer: 1 } });
    expect(r.challenges.forbidden_table.success_rate_ci95[0]).toBe(0);
  });
});
