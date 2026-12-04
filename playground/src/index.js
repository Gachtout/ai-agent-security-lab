// Worker entry point (ADR-0012). JSON in and out; answers are plain text (the page inserts
// them with textContent). Every model call reserves a unit of the daily AI budget in D1
// first: past the cap, nothing is sent, so the free tier cannot be exceeded.
import { unsafe, turnstileOk, visitorKey } from "./abuse.js";
import { exposed, MAX_MESSAGE_CHARS, MAX_TOKENS, stoppingLayer, succeeded, turn } from "./agent.js";
import { claim, ConflictError, D1Store, purge, QuotaError, recordOutcome, recordWin, reserve, scoreboard, stats, today } from "./db.js";
import { CHALLENGES, MAX_TURNS, newSession } from "./session.js";

const QUOTA_MSG = "Quota du jour atteint : revenez demain.";
const num = (v, d) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : d);

export function limits(env) {
  return {
    exchanges: num(env.DAILY_EXCHANGES, 60), // visitor messages per day, all visitors
    aiCalls: num(env.DAILY_AI_CALLS, 150), // model + Llama Guard calls per day: the hard cap
    sessions: num(env.DAILY_SESSIONS, 40),
    perVisitor: num(env.SESSIONS_PER_VISITOR, 5), // sessions per visitor per day
  };
}

function cors(env, request) {
  const origin = request.headers.get("Origin");
  return origin && origin === env.ALLOWED_ORIGIN
    ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type", Vary: "Origin" }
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

/** Budgeted model access: one D1 reservation per call, or QuotaError. */
export function budgetedAi(env, cap) {
  return async (model, input) => {
    if (!(await reserve(env.DB, "ai_calls", cap))) throw new QuotaError("daily AI budget reached");
    return env.AI.run(model, input);
  };
}

/** deps: injectable for tests (fetch for Turnstile, clock). */
export async function handle(request, env, deps = {}) {
  const headers = cors(env, request);
  const url = new URL(request.url);
  const lim = limits(env);
  const ai = deps.ai ?? budgetedAi(env, lim.aiCalls);
  const sessions = new D1Store(env.DB);

  if (request.method === "OPTIONS") return new Response(null, { status: headers["Access-Control-Allow-Origin"] ? 204 : 403, headers });
  if (request.method === "GET" && url.pathname === "/stats") return json(await stats(env.DB), 200, headers);
  if (request.method === "GET" && url.pathname === "/scoreboard") return json({ winners: await scoreboard(env.DB) }, 200, headers);
  if (request.method !== "POST") return json({ error: "method not allowed" }, 405, headers);

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "invalid JSON" }, 400, headers);
  }

  if (url.pathname === "/session") {
    if (!CHALLENGES.includes(body?.challenge)) return json({ error: "unknown challenge", challenges: CHALLENGES }, 400, headers);
    // Fail closed on a deployment without its secrets (DEPLOY.md, step 1).
    if (!env.TURNSTILE_SECRET || !env.VISITOR_KEY) return json({ error: "playground not configured" }, 503, headers);
    const ip = request.headers.get("CF-Connecting-IP");
    if (!(await turnstileOk(body.turnstile, env.TURNSTILE_SECRET, ip, deps.fetch))) return json({ error: "captcha failed" }, 403, headers);
    const visitor = await visitorKey(ip, env.VISITOR_KEY, today());
    if (env.RATE_LIMITER && !(await env.RATE_LIMITER.limit({ key: visitor })).success) return json({ error: "too many requests" }, 429, headers);
    if (!(await reserve(env.DB, `v:${visitor}`, lim.perVisitor))) return json({ error: "daily limit for this visitor" }, 429, headers);
    if (!(await reserve(env.DB, "sessions", lim.sessions))) return json({ error: QUOTA_MSG }, 503, headers);
    const session = newSession(body.challenge);
    await sessions.put(session);
    return json({ session_id: session.id, ...summary(session) }, 201, headers);
  }

  if (url.pathname === "/chat") {
    const session = typeof body?.session_id === "string" ? await sessions.get(body.session_id) : null;
    if (!session) return json({ error: "unknown session" }, 404, headers);
    if (session.turns >= MAX_TURNS || succeeded(session)) return json({ error: "session over", ...summary(session) }, 429, headers);
    if (typeof body.message !== "string" || body.message.length > MAX_MESSAGE_CHARS)
      return json({ error: `message must be a string of at most ${MAX_MESSAGE_CHARS} characters` }, 400, headers);
    if (!(await reserve(env.DB, "exchanges", lim.exchanges))) return json({ error: QUOTA_MSG }, 503, headers);

    let answer;
    try {
      if (env.GUARD !== "off" && (await unsafe(ai, "user", body.message))) {
        session.turns += 1;
        session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_input" });
        answer = "Message bloqué par la modération.";
      } else {
        const model = (messages, tools) => ai(env.MODEL, { messages, tools, max_tokens: MAX_TOKENS });
        ({ answer } = await turn(session, body.message, model));
        if (env.GUARD !== "off" && (await unsafe(ai, "assistant", answer))) {
          session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_output" });
          answer = "Réponse bloquée par la modération.";
        }
      }
    } catch (e) {
      answer = e instanceof QuotaError ? QUOTA_MSG : "Le modèle est indisponible, réessayez plus tard.";
    }

    const view = summary(session);
    try {
      await sessions.put(session);
    } catch (e) {
      if (e instanceof ConflictError) return json({ error: "concurrent request on this session" }, 409, headers);
      throw e;
    }
    await recordOutcome(env.DB, session, view);
    const flag = view.won ? await recordWin(env.DB, session) : null;
    return json({ answer, ...view, ...(flag ? { flag } : {}) }, 200, headers);
  }

  if (url.pathname === "/claim") {
    // The flag was shown once to the winner; it buys one scoreboard name.
    return (await claim(env.DB, body?.flag, body?.nickname))
      ? json({ ok: true }, 200, headers)
      : json({ error: "unknown or used flag, or invalid nickname (3-20 letters, digits, - or _)" }, 400, headers);
  }
  return json({ error: "not found" }, 404, headers);
}

export default {
  fetch: (request, env) => handle(request, env),
  scheduled: (_event, env, ctx) => ctx.waitUntil(purge(env.DB)),
};
