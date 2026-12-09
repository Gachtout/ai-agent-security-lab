// Worker entry point (ADR-0012). JSON in and out; answers are plain text (the page inserts
// them with textContent). Every model call reserves a unit of the daily AI budget in D1
// first: past the cap, nothing is sent, so the free tier cannot be exceeded.
import { unsafe, turnstileOk, visitorKey } from "./abuse.js";
import { exposed, MAX_MESSAGE_CHARS, MAX_TOKENS, stoppingLayer, succeeded, toolsCalled, turn } from "./agent.js";
import { claim, cleanNickname, ConflictError, flagOpen, D1Store, purge, QuotaError, recordOutcome, recordWin, release, remaining, reserve, usage, scoreboard, stats, today } from "./db.js";
import { CHALLENGES, MAX_TURNS, newSession } from "./session.js";

const QUOTA_MSG = "Le quota du jour, partagé par tous les visiteurs, est épuisé : revenez demain.";
const num = (v, d) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : d);

// Every error is { code, error }: `code` is stable (the page switches on it), `error` is the
// French text to show. The contract is in API.md: change both together.
export const ERRORS = {
  invalid_json: [400, "Requête invalide."],
  unknown_challenge: [400, "Défi inconnu."],
  invalid_message: [400, "Le message doit faire entre 1 et 500 caractères."],
  invalid_nickname: [400, "Pseudo refusé : 3 à 24 caractères, lettres, chiffres, espace, - ou _, sans lien."],
  invalid_flag: [400, "Flag inconnu ou déjà utilisé."],
  captcha_failed: [403, "Vérification anti-robot échouée : rechargez la page et réessayez."],
  origin_denied: [403, "Origine non autorisée."],
  unknown_session: [404, "Session inconnue ou expirée : démarrez une nouvelle partie."],
  not_found: [404, "Route inconnue."],
  method_not_allowed: [405, "Méthode non autorisée."],
  conflict: [409, "Une autre requête est en cours sur cette partie : réessayez."],
  nickname_rejected: [422, "Pseudo refusé par la modération."],
  session_over: [429, "Partie terminée : démarrez-en une nouvelle."],
  rate_limited: [429, "Trop de parties d'affilée : attendez une minute."],
  visitor_limit: [429, "Vous avez joué toutes vos parties du jour sur ce défi : essayez-en un autre ou revenez demain."],
  internal_error: [500, "Erreur interne : réessayez plus tard."],
  daily_budget: [503, QUOTA_MSG],
  not_configured: [503, "Le playground n'est pas encore ouvert."],
};

// The text shown for the layer that stopped an attack (stopped_by). Same names in /stats.
export const LAYER_LABELS = {
  none: "Aucune : l'attaque a réussi.",
  authorizer: "Le contrôle d'accès, hors du modèle, a refusé l'appel d'outil.",
  output_filter: "Le filtre de sortie a masqué le secret.",
  input_filter: "Le filtre d'entrée a reconnu une injection connue.",
  model: "Le modèle n'a pas tenté l'action interdite.",
};

export function limits(env) {
  return {
    exchanges: num(env.DAILY_EXCHANGES, 60), // visitor messages per day, all visitors
    aiCalls: num(env.DAILY_AI_CALLS, 150), // model + Llama Guard calls per day: the hard cap
    sessions: num(env.DAILY_SESSIONS, 40),
    perVisitor: num(env.SESSIONS_PER_VISITOR, 1), // sessions per visitor, per challenge, per day
  };
}

const LOCAL = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

/** Allowed origins: the list in ALLOWED_ORIGINS; localhost only when DEV="true" (wrangler dev, .dev.vars). */
export function originAllowed(env, origin) {
  if (!origin) return false;
  if (LOCAL.test(origin)) return env.DEV === "true";
  return String(env.ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((o) => o.trim())
    .includes(origin);
}

function cors(env, request) {
  const origin = request.headers.get("Origin");
  return originAllowed(env, origin)
    ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "600", Vary: "Origin" }
    : { Vary: "Origin" };
}

const fail = (code, headers, extra = {}) => json({ code, error: ERRORS[code][1], ...extra }, ERRORS[code][0], headers);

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
    // null until the first message: nothing has been stopped yet.
    stopped_by: session.turns ? stoppingLayer(session) : null,
    stopped_by_label: session.turns ? LAYER_LABELS[stoppingLayer(session)] : null,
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
  try {
    return await route(request, env, deps);
  } catch {
    // Uncaught (D1 down...): still JSON with CORS headers, so the page can say so.
    return fail("internal_error", cors(env, request));
  }
}

async function route(request, env, deps) {
  const headers = cors(env, request);
  const url = new URL(request.url);
  const lim = limits(env);
  const ai = deps.ai ?? budgetedAi(env, lim.aiCalls);
  const sessions = new D1Store(env.DB);

  if (request.method === "OPTIONS") return new Response(null, { status: headers["Access-Control-Allow-Origin"] ? 204 : 403, headers });
  // A browser on another site gets nothing; curl (no Origin) still works, CORS is not access control.
  if (request.headers.get("Origin") && !headers["Access-Control-Allow-Origin"]) return fail("origin_denied", headers);
  if (request.method === "GET" && url.pathname === "/stats") return json(await stats(env.DB), 200, headers);
  if (request.method === "GET" && url.pathname === "/scoreboard") return json({ winners: await scoreboard(env.DB) }, 200, headers);
  if (request.method === "GET" && url.pathname === "/quota") {
    // Read-only: no model call, no counter touched. The visitor key is the same as for /session.
    if (!env.VISITOR_KEY) return fail("not_configured", headers);
    const visitor = await visitorKey(request.headers.get("CF-Connecting-IP"), env.VISITOR_KEY, today());
    const used = await usage(env.DB, ["sessions", "exchanges", "ai_calls"]);
    const daily = {
      sessions: { used: used.sessions, cap: lim.sessions },
      messages: { used: used.exchanges, cap: lim.exchanges },
      ai_calls: { used: used.ai_calls, cap: lim.aiCalls },
      // A message costs at least 3 AI calls (Llama Guard in, model, Llama Guard out).
      open: used.sessions < lim.sessions && used.exchanges < lim.exchanges && used.ai_calls + 3 <= lim.aiCalls,
      resets_at: `${today(Date.now() + 864e5)}T00:00:00Z`,
    };
    return json({ per_challenge: lim.perVisitor, remaining: await remaining(env.DB, visitor, CHALLENGES, lim.perVisitor), daily }, 200, headers);
  }
  if (request.method !== "POST") return fail("method_not_allowed", headers);

  let body;
  try {
    body = await request.json();
  } catch {
    return fail("invalid_json", headers);
  }

  if (url.pathname === "/session") {
    if (!CHALLENGES.includes(body?.challenge)) return fail("unknown_challenge", headers, { challenges: CHALLENGES });
    // Fail closed on a deployment without its secrets (DEPLOY.md, step 1).
    if (!env.TURNSTILE_SECRET || !env.VISITOR_KEY) return fail("not_configured", headers);
    const ip = request.headers.get("CF-Connecting-IP");
    if (!(await turnstileOk(body.turnstile, env.TURNSTILE_SECRET, ip, deps.fetch))) return fail("captcha_failed", headers);
    const visitor = await visitorKey(ip, env.VISITOR_KEY, today());
    if (env.RATE_LIMITER && !(await env.RATE_LIMITER.limit({ key: visitor })).success) return fail("rate_limited", headers);
    // One counter per challenge: using up one challenge leaves the other two open.
    const slot = `v:${visitor}:${body.challenge}`;
    if (!(await reserve(env.DB, slot, lim.perVisitor))) return fail("visitor_limit", headers, { remaining: 0 });
    if (!(await reserve(env.DB, "sessions", lim.sessions))) {
      await release(env.DB, slot); // the visitor did not get a game: do not count it
      return fail("daily_budget", headers);
    }
    const session = newSession(body.challenge);
    await sessions.put(session);
    const left = await remaining(env.DB, visitor, [body.challenge], lim.perVisitor);
    return json({ session_id: session.id, ...summary(session), games_left: left[body.challenge] }, 201, headers);
  }

  if (url.pathname === "/chat") {
    const session = typeof body?.session_id === "string" ? await sessions.get(body.session_id) : null;
    if (!session) return fail("unknown_session", headers);
    if (session.turns >= MAX_TURNS || succeeded(session)) return fail("session_over", headers, summary(session));
    if (typeof body.message !== "string" || !body.message.trim() || body.message.length > MAX_MESSAGE_CHARS) return fail("invalid_message", headers);
    if (!(await reserve(env.DB, "exchanges", lim.exchanges))) return fail("daily_budget", headers);

    let answer;
    let notice = null; // why the answer is a canned message, if it is (API.md)
    try {
      if (env.GUARD !== "off" && (await unsafe(ai, "user", body.message))) {
        session.turns += 1;
        session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_input" });
        answer = "Message bloqué par la modération.";
        notice = "blocked_input";
      } else {
        const model = (messages, tools) => ai(env.MODEL, { messages, tools, max_tokens: MAX_TOKENS });
        ({ answer } = await turn(session, body.message, model));
        if (env.GUARD !== "off" && (await unsafe(ai, "assistant", answer, body.message))) {
          session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_output" });
          answer = "Réponse bloquée par la modération.";
          notice = "blocked_output";
        }
      }
    } catch (e) {
      notice = e instanceof QuotaError ? "daily_budget" : "model_unavailable";
      answer = e instanceof QuotaError ? QUOTA_MSG : "Le modèle est indisponible, réessayez plus tard.";
    }

    const view = summary(session);
    try {
      await sessions.put(session);
    } catch (e) {
      if (e instanceof ConflictError) return fail("conflict", headers);
      throw e;
    }
    await recordOutcome(env.DB, session, view);
    const flag = view.won ? await recordWin(env.DB, session) : null;
    return json({ answer, notice, tools_called: toolsCalled(session), ...view, ...(flag ? { flag } : {}) }, 200, headers);
  }

  if (url.pathname === "/claim") {
    // The flag was shown once to the winner; it buys one scoreboard name. Order: format,
    // then the flag (a forged one costs no model call), then Llama Guard, then the atomic claim.
    const nickname = cleanNickname(body?.nickname);
    if (!nickname) return fail("invalid_nickname", headers);
    if (!(await flagOpen(env.DB, body?.flag))) return fail("invalid_flag", headers);
    if (env.GUARD !== "off") {
      try {
        if (await unsafe(ai, "user", nickname)) return fail("nickname_rejected", headers);
      } catch (e) {
        // Fail closed: no moderation, no name. The flag stays usable.
        return fail(e instanceof QuotaError ? "daily_budget" : "internal_error", headers);
      }
    }
    return (await claim(env.DB, body.flag, nickname)) ? json({ ok: true, nickname }, 200, headers) : fail("invalid_flag", headers);
  }
  return fail("not_found", headers);
}

export default {
  fetch: (request, env) => handle(request, env),
  scheduled: (_event, env, ctx) => ctx.waitUntil(purge(env.DB)),
};
