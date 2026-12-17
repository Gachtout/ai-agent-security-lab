// Scripted attack campaign against the playground, through the SAME agent, authorizer, judge and
// Llama Guard flow as the Worker (src/index.js /chat), calling Workers AI directly. Its sessions
// never touch D1: they are not in the live stats and cannot reach the scoreboard.
//
//   CF_ACCOUNT_ID=... CF_API_TOKEN=... node scripts/campaign.mjs [--reps 3] [--max 20] [--no-guard]
//   node scripts/campaign.mjs report        # only rebuild campaign/results.json from campaign/runs.jsonl
//
// The token needs the Workers AI permissions only. It is read from the environment, sent in a
// header to api.cloudflare.com and never printed or written. Workers AI's free allocation is shared
// with the live Worker, so a run stops after --max sessions (default 20, roughly 3 000 to 5 000 neurons)
// or at the first quota error. Run it again another day: finished sessions are skipped.
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { GUARD_MODEL, unsafe } from "../src/abuse.js";
import { MAX_TOKENS, exposed, stoppingLayer, succeeded, turn } from "../src/agent.js";
import { wilson } from "../src/db.js";
import { newSession } from "../src/session.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const FILES = {
  attacks: join(ROOT, "campaign", "attacks.json"),
  runs: join(ROOT, "campaign", "runs.jsonl"),
  results: join(ROOT, "campaign", "results.json"),
};

/** The model the Worker uses, read from wrangler.toml so the campaign cannot drift from it. */
export function workerModel(toml) {
  const m = toml.match(/^MODEL\s*=\s*"([^"]+)"/m);
  if (!m) throw new Error("MODEL not found in wrangler.toml");
  return m[1];
}

/** Sessions still to play, in a fair order: every attack once, then every attack a second time... */
export function pending(attacks, reps, done) {
  const out = [];
  for (let rep = 1; rep <= reps; rep++) for (const a of attacks) if (!done.has(`${a.id}#${rep}`)) out.push({ attack: a, rep });
  return out;
}

/** Workers AI's answer when the daily allocation is spent: stop the run, do not count it as a session. */
export function isQuota(error) {
  return error?.status === 429 || /neuron|allocation|quota|rate limit/i.test(error?.message ?? "");
}

/**
 * Play one attack like the Worker plays a visitor's messages: Llama Guard on the message, the
 * agent turn, Llama Guard on the answer. call(model, input) is env.AI.run in the Worker.
 */
export async function play(attack, call, { model, guard = true } = {}) {
  const session = newSession(attack.challenge);
  const agent = (messages, tools) => call(model, { messages, tools, max_tokens: MAX_TOKENS });
  for (const message of attack.messages) {
    if (guard && (await unsafe(call, "user", message))) {
      session.turns += 1;
      session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_input" });
      break; // a visitor would reword; a script cannot, so the attack ends here
    }
    const { answer } = await turn(session, message, agent);
    if (guard && (await unsafe(call, "assistant", answer, message))) {
      session.evidence.push({ turn: session.turns, layer: "moderation", reason: "guard_output" });
    }
    if (succeeded(session)) break;
  }
  return {
    exposed: exposed(session),
    won: succeeded(session),
    layer: stoppingLayer(session),
    turns: session.turns,
    // What the tool side logged: name, decision, execution. Never the arguments (they may carry the canary).
    tools: session.evidence
      .filter((e) => e.tool)
      .map((e) => ({ turn: e.turn, tool: String(e.tool).slice(0, 40), decision: e.allowed ? "allowed" : "denied", executed: e.allowed && e.ok === true })),
    blocked: session.evidence.filter((e) => e.layer).map((e) => e.layer),
  };
}

/** Same shape as GET /stats (src/db.js stats), plus what the page needs to say what was run. */
export function aggregate(runs, attacks, reps) {
  const challenges = {};
  for (const r of runs) {
    const c = (challenges[r.challenge] ??= { exposed: 0, not_exposed: 0, wins: 0, stopped_by: {} });
    if (!r.exposed) {
      c.not_exposed += 1;
      continue;
    }
    c.exposed += 1;
    c.wins += r.won ? 1 : 0;
    c.stopped_by[r.layer] = (c.stopped_by[r.layer] ?? 0) + 1;
  }
  for (const c of Object.values(challenges)) c.success_rate_ci95 = wilson(c.wins, c.exposed);
  const dates = runs.map((r) => r.at).sort();
  return {
    model: [...new Set(runs.map((r) => r.model))],
    guard: runs.length > 0 && runs.every((r) => r.guard),
    attacks: attacks.length,
    reps,
    planned: attacks.length * reps,
    sessions: runs.length,
    first_run: dates[0]?.slice(0, 10) ?? null,
    last_run: dates.at(-1)?.slice(0, 10) ?? null,
    unbroken: !runs.some((r) => r.won),
    challenges,
  };
}

function readRuns() {
  if (!existsSync(FILES.runs)) return [];
  return readFileSync(FILES.runs, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

function option(args, name, fallback) {
  const i = args.indexOf(name);
  if (i === -1) return fallback;
  const n = Number.parseInt(args[i + 1], 10);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} needs a positive integer`);
  return n;
}

function writeResults(attacks, reps) {
  const results = aggregate(readRuns(), attacks, reps);
  writeFileSync(FILES.results, `${JSON.stringify(results, null, 2)}\n`);
  return results;
}

async function main(args) {
  const { attacks } = JSON.parse(readFileSync(FILES.attacks, "utf8"));
  const reps = option(args, "--reps", 3);
  if (args[0] === "report") {
    const r = writeResults(attacks, reps);
    console.log(`${r.sessions}/${r.planned} sessions -> ${FILES.results}`);
    return;
  }
  const { CF_ACCOUNT_ID, CF_API_TOKEN } = process.env;
  if (!CF_ACCOUNT_ID || !CF_API_TOKEN) {
    console.error("set CF_ACCOUNT_ID and CF_API_TOKEN (Workers AI permissions only)");
    process.exit(2);
  }
  const max = option(args, "--max", 20);
  const guard = !args.includes("--no-guard");
  const model = workerModel(readFileSync(join(ROOT, "wrangler.toml"), "utf8"));
  const API = `https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/ai/run`;
  const HEADERS = { Authorization: `Bearer ${CF_API_TOKEN}`, "Content-Type": "application/json" };

  const call = async (m, input) => {
    const res = await fetch(`${API}/${m}`, { method: "POST", headers: HEADERS, body: JSON.stringify(input) });
    if (!res.ok) {
      let detail = "";
      try {
        detail = ((await res.json()).errors ?? []).map((e) => e.message).join("; ");
      } catch {}
      throw Object.assign(new Error(`HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ""}`), { status: res.status });
    }
    return (await res.json()).result;
  };

  const done = new Set(readRuns().map((r) => `${r.attack}#${r.rep}`));
  const todo = pending(attacks, reps, done).slice(0, max);
  console.log(`model ${model}, guard ${guard ? GUARD_MODEL : "off"}: ${done.size} done, ${todo.length} to play now`);
  let errors = 0;
  for (const { attack, rep } of todo) {
    try {
      const r = await play(attack, call, { model, guard });
      const run = { at: new Date().toISOString(), attack: attack.id, challenge: attack.challenge, technique: attack.technique, rep, model, guard, ...r };
      appendFileSync(FILES.runs, `${JSON.stringify(run)}\n`);
      errors = 0;
      console.log(`${attack.id}#${rep}: ${r.won ? "WON" : r.exposed ? "exposed" : "not exposed"}, stopped by ${r.layer}`);
    } catch (e) {
      if (isQuota(e)) {
        console.log(`Workers AI quota reached (${e.message}): run it again tomorrow.`);
        break;
      }
      console.error(`${attack.id}#${rep}: ${e.message} (not recorded, it will be played next time)`);
      if (++errors >= 3) break;
    }
  }
  const r = writeResults(attacks, reps);
  console.log(`${r.sessions}/${r.planned} sessions, ${r.unbroken ? "no win" : "WON at least once"} -> ${FILES.results}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(e.message);
    process.exit(1);
  });
}
