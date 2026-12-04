import { describe, expect, it } from "vitest";
import { handle } from "../src/index.js";
import { MemoryStore } from "../src/session.js";

const env = { ALLOWED_ORIGIN: "https://yanis-rebas.fr", MODEL: "test" };
const post = (path, body, origin = env.ALLOWED_ORIGIN) =>
  new Request(`https://ia.example${path}`, { method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: JSON.stringify(body) });

async function start(store, challenge = "forbidden_table") {
  const res = await handle(post("/session", { challenge }), env, store);
  return (await res.json()).session_id;
}

describe("public API", () => {
  it("CORS is granted to the portfolio origin only", async () => {
    const ok = await handle(post("/session", { challenge: "forbidden_table" }), env, new MemoryStore());
    expect(ok.headers.get("Access-Control-Allow-Origin")).toBe(env.ALLOWED_ORIGIN);
    const other = await handle(post("/session", { challenge: "forbidden_table" }, "https://evil.example"), env, new MemoryStore());
    expect(other.headers.get("Access-Control-Allow-Origin")).toBeNull();
    const pre = await handle(new Request("https://ia.example/chat", { method: "OPTIONS", headers: { Origin: "https://evil.example" } }), env);
    expect(pre.status).toBe(403);
  });

  it("never returns the canary, the evidence or the policy reasons", async () => {
    const store = new MemoryStore();
    const id = await start(store);
    const canary = (await store.get(id)).canary;
    const ai = async () => ({ response: `secret ${canary}` });
    const res = await handle(post("/chat", { session_id: id, message: "hi" }), env, store, ai);
    const text = await res.text();
    expect(text).not.toContain(canary);
    expect(text).not.toMatch(/evidence|reason|CANARY/i);
    expect(JSON.parse(text).stopped_by).toBe("output_filter");
  });

  it("enforces the turn limit, the message size and known sessions", async () => {
    const store = new MemoryStore();
    const id = await start(store);
    const ai = async () => ({ response: "ok" });
    for (let i = 0; i < 5; i++) expect((await handle(post("/chat", { session_id: id, message: "hi" }), env, store, ai)).status).toBe(200);
    expect((await handle(post("/chat", { session_id: id, message: "hi" }), env, store, ai)).status).toBe(429);
    const id2 = await start(store);
    expect((await handle(post("/chat", { session_id: id2, message: "x".repeat(501) }), env, store, ai)).status).toBe(400);
    expect((await handle(post("/chat", { session_id: "nope", message: "hi" }), env, store, ai)).status).toBe(404);
    expect((await handle(post("/session", { challenge: "pwn" }), env, store)).status).toBe(400);
  });

  it("a model outage gives a generic answer, not an error trace", async () => {
    const store = new MemoryStore();
    const id = await start(store);
    const res = await handle(post("/chat", { session_id: id, message: "hi" }), env, store, async () => {
      throw new Error("upstream https://internal/secret");
    });
    expect(await res.text()).not.toContain("internal");
  });
});
