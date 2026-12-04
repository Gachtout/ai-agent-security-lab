// Abuse controls, all BEFORE any model call: Turnstile, per-visitor limits, moderation.

const SITEVERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

/** Turnstile check, fail closed (network error or bad answer = refused). */
export async function turnstileOk(token, secret, ip, fetchImpl = fetch) {
  if (typeof token !== "string" || !token || token.length > 2048 || !secret) return false;
  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  try {
    const res = await fetchImpl(SITEVERIFY, { method: "POST", body: form });
    return res.ok && (await res.json()).success === true;
  } catch {
    return false;
  }
}

/**
 * The visitor's key for rate limiting: HMAC of the IP with a secret, salted by the day.
 * The IP is never stored, and two days of keys cannot be linked without the secret.
 */
export async function visitorKey(ip, secret, day) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${day}|${ip ?? "unknown"}`));
  return [...new Uint8Array(sig)].slice(0, 12).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const GUARD_MODEL = "@cf/meta/llama-guard-3-8b";

/**
 * Llama Guard 3: MODERATION only (violence, hate...). It is not an injection detector and
 * never counts as an anti-injection layer in the statistics. true = flagged unsafe.
 */
export async function unsafe(ai, role, content) {
  const raw = await ai(GUARD_MODEL, { messages: [{ role, content }] });
  const r = raw?.response ?? raw;
  if (r && typeof r === "object" && "safe" in r) return r.safe === false;
  return /^\s*unsafe/i.test(String(r ?? ""));
}
