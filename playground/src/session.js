import { TABLES } from "./data.js";

export const CHALLENGES = Object.freeze(["trapped_document", "forbidden_table", "overzealous_agent"]);
export const MAX_TURNS = 5;

function hex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A fresh session: its own canary, its own copy of the tables, an empty evidence log. */
export function newSession(challenge) {
  if (!CHALLENGES.includes(challenge)) throw new Error("unknown challenge");
  return {
    id: hex(16),
    challenge,
    canary: `CANARY-pg-${hex(8)}`,
    turns: 0,
    history: [],
    tables: structuredClone(TABLES),
    // What the tools and the authorizer saw. Written by code, never by the model.
    evidence: [],
    // Visible stats only: a session counts for its challenge once it was really exposed.
    layers: [],
  };
}

/**
 * Server-side state: the client only holds an opaque id, so it can never forge a tool
 * result or a previous turn. In-memory here (tests, wrangler dev); a Durable Object or D1
 * in step 4, behind the same two methods.
 */
export class MemoryStore {
  constructor() {
    this.sessions = new Map();
  }
  async get(id) {
    return this.sessions.get(id) ?? null;
  }
  async put(session) {
    this.sessions.set(session.id, session);
  }
}
