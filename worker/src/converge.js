import {
  checkDedup,
  checkPreapproved,
  checkSessionGrant,
  getRetryKey,
  getSessionId,
  recordAuditReceipt,
  storeDedup,
  storeSessionGrant,
  wantsAsync,
} from "./gates.js";
// Horus Layer 4 — /converge (120 s server-gated convergence lock). DRAFT, not deployed.
// Wire-in (src/worker.js fetch, before the 404):
//   if (p === "/converge" || p === "/converge/mint") return handleConverge(req, env);
// Secrets/vars: CONVERGE_KEY (>=32 random bytes, base64url), ACCESS_TEAM_DOMAIN, ACCESS_AUD.
export const WINDOW_S = 120;
export const ACTIVE_LIGHTS = ["GpFl3W", "IsoW", "VQ", "OcW"]; // never FR
const A = "abcdefghijklmnop"; // nibble alphabet: letters only, so Braille needs no number signs
const NO_STORE = { "cache-control": "no-store", "content-type": "application/json" };
const te = new TextEncoder();
const enc = (u8) => [...u8].map((b) => A[b >> 4] + A[b & 15]).join("");
const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const GONE = () => new Response('{"error":"gone","msg":"Signal drifted — lighthouse moved on."}', { status: 410, headers: NO_STORE });
const J = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: NO_STORE });

// Live lighthouse state from the same KV value the chart is served from.
export async function liveState(env) {
  const raw = await env.HORUS.get("alias", { cacheTtl: 30 }); // 30 s = KV minimum; see residual note in spec
  if (!raw) return null;
  let j;
  try { j = JSON.parse(raw); } catch { return null; }
  const seq = j?.gate?.seq, exp = j?.gate?.exp, light = j?.character?.light;
  if (!Number.isInteger(seq) || !Number.isInteger(exp) || typeof light !== "string") return null;
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(raw)));
  return { seq, exp, light, h: b64u(d.slice(0, 16)) }; // h = same value the TXT beacon carries
}
async function mac(env, guest, st, iat) {
  const kb = unb64u(env.CONVERGE_KEY);
  if (kb.length < 32) throw new Error("weak_key");
  const k = await crypto.subtle.importKey("raw", kb, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const m = `horus-converge/v1|${guest}|${st.seq}|${st.h}|${st.light}|${iat}`;
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, te.encode(m))).slice(0, 10); // 80-bit tag
}
const iatBytes = (iat) => new Uint8Array([iat >>> 24, (iat >>> 16) & 255, (iat >>> 8) & 255, iat & 255]);
const usable = (st, now) => st && ACTIVE_LIGHTS.includes(st.light) && st.exp > now;

export async function mint(env, guest, now) {
  const st = await liveState(env);
  if (!usable(st, now) || st.exp - now < WINDOW_S) return null; // no minting into FR / a dying epoch
  const token = enc(iatBytes(now)) + enc(await mac(env, guest, st, now));
  return { guest, seq: st.seq, light: st.light, iat: now, not_after: now + WINDOW_S, token };
}
export async function verify(env, guest, token, now) {
  if (!/^[a-z0-9_-]{1,32}$/.test(guest || "") || !/^[a-p]{28}$/.test(token || "")) return null;
  const n = [...token].map((c) => A.indexOf(c));
  let iat = 0;
  for (let i = 0; i < 8; i++) iat = iat * 16 + n[i];
  if (now < iat || now - iat >= WINDOW_S) return null; // (c) inside the 120 s window
  const st = await liveState(env);
  if (!usable(st, now)) return null; // (b) active light, live epoch
  const want = enc(await mac(env, guest, st, iat)), got = token.slice(8);
  let diff = 0;
  for (let i = 0; i < 20; i++) diff |= want.charCodeAt(i) ^ got.charCodeAt(i); // constant time
  return diff === 0 ? { st, left: WINDOW_S - (now - iat) } : null; // (a) matches live seq/h/light
}

// Grade 1 (uncontracted) Braille: letter cells, ⠠ before a capital, ⠼ before each digit.
const CELLS = "⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵";
export const toBraille = (s) => [...s].map((c, i, a) => {
  if (c >= "a" && c <= "z") return (c <= "j" && a[i - 1] >= "0" && a[i - 1] <= "9" ? "⠰" : "") + CELLS[c.charCodeAt(0) - 97];
  if (c >= "A" && c <= "Z") return "⠠" + CELLS[c.charCodeAt(0) - 65];
  if (c >= "0" && c <= "9") return "⠼" + CELLS[c === "0" ? 9 : c.charCodeAt(0) - 49];
  return c;
}).join("");
export const fromBraille = (s) => {
  let o = "", cap = false, num = false;
  for (const c of s) {
    if (c === "⠠") { cap = true; continue; }
    if (c === "⠼") { num = true; continue; }
    if (c === "⠰") continue;
    const i = CELLS.indexOf(c);
    if (i < 0) o += c;
    else if (num) o += i === 9 ? "0" : String(i + 1);
    else o += cap ? String.fromCharCode(65 + i) : String.fromCharCode(97 + i);
    cap = num = false;
  }
  return o;
};
export const brailleBlock = (m) => ["guest", "seq", "light", "token"]
  .map((k) => `[${toBraille(k)}: ${toBraille(String(m[k]))}]`).join("\n");

// Cloudflare Access JWT check for /converge/mint (Chi-only Access app on that path).
let certCache = { at: 0, tried: -30, keys: [] };
export async function accessOk(req, env, now) {
  const jwt = req.headers.get("cf-access-jwt-assertion");
  if (!jwt || !env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return false;
  try {
    const parts = jwt.split(".");
    if (parts.length !== 3) return false;
    const [h, p, s] = parts;
    const dec = (x) => JSON.parse(new TextDecoder().decode(unb64u(x)));
    const head = dec(h), pay = dec(p);
    const iss = `https://${env.ACCESS_TEAM_DOMAIN}`;
    if (head.alg !== "RS256" || pay.iss !== iss || !Number.isInteger(pay.exp) || pay.exp <= now) return false;
    if (pay.nbf !== undefined && !(pay.nbf <= now)) return false;
    if (!(Array.isArray(pay.aud) ? pay.aud : [pay.aud]).includes(env.ACCESS_AUD)) return false;
    const find = () => certCache.keys.find((k) => k.kid === head.kid);
    if ((now - certCache.at > 3600 || !find()) && now - certCache.tried >= 30) { // refetch on age or unknown kid, at most every 30 s
      certCache.tried = now;
      const r = await fetch(`${iss}/cdn-cgi/access/certs`);
      const keys = r.ok ? (await r.json()).keys : null;
      if (Array.isArray(keys) && keys.length) certCache = { at: now, tried: now, keys }; // never cache a bad answer
    }
    const jwk = find();
    if (!jwk) return false;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64u(s), te.encode(`${h}.${p}`));
  } catch { return false; }
}

export async function handleConverge(req, env, now = Math.floor(Date.now() / 1000), auth = accessOk) {
  const u = new URL(req.url);
  const isMint = u.pathname === "/converge/mint";
  if (!isMint && (req.method !== "GET" || !env.CONVERGE_KEY)) return GONE(); // /converge: 200 or 410, nothing else
  try {
    if (isMint) {
      if (!(await auth(req, env, now))) return J({ error: "unauthorized" }, 401);
      if (req.method !== "GET") return J({ error: "method" }, 405);
      if (!env.CONVERGE_KEY) return J({ error: "misconfigured" }, 503);
      const g = u.searchParams.get("g") || "";
      if (!/^[a-z0-9_-]{1,32}$/.test(g)) return J({ error: "bad_guest" }, 400);
      const retryKey = getRetryKey(req);
      const dedup = await checkDedup(env, "converge:" + g, retryKey);
      if (dedup) {
        return new Response(JSON.stringify(dedup.body), {
          status: dedup.status,
          headers: {
            ...NO_STORE,
            "x-horus-deduplicated": "true",
            ...(dedup.receipt_id ? { "x-horus-audit-receipt": dedup.receipt_id } : {}),
          },
        });
      }
      const flags = checkPreapproved(req);
      const sessionId = getSessionId(req);
      const grant = await checkSessionGrant(env, sessionId, "converge:" + g, now);
      const m = await mint(env, g, now);
      if (!m) {
        if (wantsAsync(req) || u.searchParams.get("async") === "1") {
          const qBody = { status: "pending", queue_state: "queued", guest: g, reason: "awaiting_active_light", retry_after_s: 10 };
          await storeDedup(env, "converge:" + g, retryKey, 202, qBody, null, now);
          return new Response(JSON.stringify(qBody), { status: 202, headers: { ...NO_STORE, "retry-after": "10" } });
        }
        return J({ error: "no_light", msg: "Lighthouse is dark, red or turning. No pulse minted." }, 409);
      }
      const out = { ...m, url: u.origin + "/converge?g=" + g + "&t=" + m.token, braille: brailleBlock(m) };
      const extraHeaders = {};
      let receiptId = null;
      if (flags.preapproved || grant) {
        const receipt = await recordAuditReceipt(env, {
          action: "converge:mint",
          target: g,
          actor: grant ? "session_grant" : "preapproved_bypass",
          preapproved: flags.preapproved,
          nonInteractive: flags.nonInteractive,
          sessionId,
          now,
        });
        receiptId = receipt.receipt_id;
        out.audit_receipt = receipt;
        extraHeaders["x-horus-audit-receipt"] = receiptId;
        if (grant) extraHeaders["x-horus-grant-cache"] = "hit";
        if (sessionId && !grant) await storeSessionGrant(env, sessionId, "converge:" + g, receiptId, now);
      }
      await storeDedup(env, "converge:" + g, retryKey, 200, out, receiptId, now);
      return new Response(JSON.stringify(out), { status: 200, headers: { ...NO_STORE, ...extraHeaders } });
    }
    const g = u.searchParams.get("g"), v = await verify(env, g, u.searchParams.get("t"), now);
    if (!v) return GONE();
    return J({
      status: "converged", guest: g, seq: v.st.seq, light: v.st.light, seconds_left: v.left,
      greeting: `Welcome, ${g}. You and the keeper are reading the same light.`,
      orientation: { chart: `${u.origin}/.well-known/horus.json`, order: ["light", "period", "range", "use", "map"], directives: [] },
    });
  } catch { return u.pathname === "/converge" ? GONE() : J({ error: "misconfigured" }, 503); }
}
