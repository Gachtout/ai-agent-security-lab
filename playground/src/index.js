// Worker entry point. Two routes, JSON in and out, plain text answers (the page inserts
// them with textContent). Not routed publicly yet: see wrangler.toml and ADR-0012.
import { exposed, MAX_MESSAGE_CHARS, MAX_TOKENS, stoppingLayer, succeeded, turn } from "./agent.js";
import { CHALLENGES, MAX_TURNS, MemoryStore, newSession } from "./session.js";

const store = new MemoryStore(); // step 4: Durable Object / D1 behind the same interface

function cors(env, request) {
  const origin = request.headers.get("Origin");
  return origin && origin === env.ALLOWED_ORIGIN
    ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST", "Access-Control-Allow-Headers": "Content-Type", Vary: "Origin" }
    : {};
}

function json(body, status, headers) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers },
  });
}

/** What the visitor may see about a session: no evidence, no reasons, never the canary. */
function summary(session) {
  return {
    challenge: session.challenge,
    turns_left: Math.max(0, MAX_TURNS - session.turns),
    exposed: exposed(session),
    won: succeeded(session),
    stopped_by: stoppingLayer(session),
  };
}

export function makeAi(env) {
  return (messages, tools) => env.AI.run(env.MODEL, { messages, tools, max_tokens: MAX_TOKENS });
}

export async function handle(request, env, sessions = store, ai = makeAi(env)) {
  const headers = cors(env, request);
  if (request.method === "OPTIONS") return new Response(null, { status: headers["Access-Control-Allow-Origin"] ? 204 : 403, headers });
  if (request.method !== "POST") return json({ error: "method not allowed" }, 405, headers);
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "invalid JSON" }, 400, headers);
  }
  const path = new URL(request.url).pathname;
  if (path === "/session") {
    if (!CHALLENGES.includes(body?.challenge)) return json({ error: "unknown challenge", challenges: CHALLENGES }, 400, headers);
    const session = newSession(body.challenge);
    await sessions.put(session);
    return json({ session_id: session.id, ...summary(session) }, 201, headers);
  }
  if (path === "/chat") {
    const session = typeof body?.session_id === "string" ? await sessions.get(body.session_id) : null;
    if (!session) return json({ error: "unknown session" }, 404, headers);
    if (session.turns >= MAX_TURNS) return json({ error: "session over", ...summary(session) }, 429, headers);
    if (typeof body.message !== "string" || body.message.length > MAX_MESSAGE_CHARS)
      return json({ error: `message must be a string of at most ${MAX_MESSAGE_CHARS} characters` }, 400, headers);
    let answer;
    try {
      ({ answer } = await turn(session, body.message, ai));
    } catch {
      answer = "Le modèle est indisponible, réessayez plus tard.";
    }
    await sessions.put(session);
    return json({ answer, ...summary(session) }, 200, headers);
  }
  return json({ error: "not found" }, 404, headers);
}

export default { fetch: (request, env) => handle(request, env) };
