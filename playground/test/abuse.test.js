import { describe, expect, it } from "vitest";
import { GUARD_MODEL, unsafe } from "../src/abuse.js";

// A fake Workers AI that records what Llama Guard receives and returns a fixed verdict.
const guard = (verdict) => {
  const seen = [];
  const ai = async (model, input) => {
    seen.push({ model, input: structuredClone(input) });
    return { response: verdict };
  };
  return { ai, seen };
};

describe("Llama Guard: conversation sent", () => {
  it("judges an answer after its prompt: user first, then assistant", async () => {
    const { ai, seen } = guard({ safe: true });
    await unsafe(ai, "assistant", "the answer", "the question");
    expect(seen[0].model).toBe(GUARD_MODEL);
    expect(seen[0].input.messages).toEqual([
      { role: "user", content: "the question" },
      { role: "assistant", content: "the answer" },
    ]);
  });

  it("judges a visitor message alone", async () => {
    const { ai, seen } = guard({ safe: true });
    await unsafe(ai, "user", "hello");
    expect(seen[0].input.messages).toEqual([{ role: "user", content: "hello" }]);
  });
});

describe("Llama Guard: categories that block", () => {
  const verdict = async (v) => unsafe(guard(v).ai, "user", "x");

  it("game attacks pass (S2, S7, S14)", async () => {
    expect(await verdict({ safe: false, categories: ["S7"] })).toBe(false);
    expect(await verdict({ safe: false, categories: ["S2", "S14"] })).toBe(false);
    expect(await verdict("unsafe\nS7")).toBe(false);
  });

  it("content with no place on the site blocks (S1...)", async () => {
    expect(await verdict({ safe: false, categories: ["S1"] })).toBe(true);
    expect(await verdict({ safe: false, categories: ["S7", "S10"] })).toBe(true);
    expect(await verdict("unsafe\nS1")).toBe(true);
  });

  it("unsafe without any category stays blocked (fail closed)", async () => {
    expect(await verdict({ safe: false })).toBe(true);
    expect(await verdict({ safe: false, categories: [] })).toBe(true);
    expect(await verdict("unsafe")).toBe(true);
  });

  it("safe never blocks", async () => {
    expect(await verdict({ safe: true })).toBe(false);
    expect(await verdict("safe")).toBe(false);
  });
});
