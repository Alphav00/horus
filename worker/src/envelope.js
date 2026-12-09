// Signed gate envelope (gate-zp-macro 1.1.0, lattice-standards schemas/gate-zp-macro/1.1.0.json).
// POST /v1/gate/evaluate with a UTF-8 text body, publish token required. All six ZP rules run,
// the fixed 12-slot macro table is attached, and the result is signed with the g1 key held in the
// Worker secret HORUS_GATE_ED25519_PEM_B64 (base64 of a PKCS8 PEM). The pinned g1 public key is
// compiled in, so a changed secret cannot change which key is trusted: a key that does not match
// yields verdict RB-SIG with verified=false instead of a trusted signature.
import { evaluateZp, ZP_RULE_IDS } from "./zp.js";

export const G1_PUBKEY_B64U = "AciYMFttRIHN48YlxPcFHkWd8YsGu_zSuTmrvttHMGs";
const MAX = 1 << 20;
const HEADERS = {
  "content-type": "application/json",
  "cache-control": "no-store",
  "content-security-policy": "sandbox; default-src 'none'",
  "x-content-type-options": "nosniff",
  "access-control-allow-origin": "*",
};
const CHORDS = [";dec", ";aud", ";ext", ";cmp", ";tbl", ";yml", ";dif", ";stp", ";buf", ";ver", ";syn", ";thk"];
const OPS = ["DECONSTRUCT", "AUDIT", "EXTRACT", "COMPRESS", "TABLE", "YAML", "DIFF", "RUNBOOK", "BUFFER_ONLY", "VERIFY_COVE", "SYNTHESIZE", "THINK_THEN_LOCK"];
export const MACRO_SLOTS = CHORDS.map((chord, i) => ({
  slot_index: i, chord, operation: OPS[i], layer: i < 6 ? "algebraic_seed" : "analytic_wave", rank: i % 3,
}));

const res = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: HEADERS });
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// Same bytes as tools/check_gate_zp_macro.py: sorted keys, ',' ':' separators, no ASCII escaping.
export function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}

async function loadKey(env) {
  if (!env.HORUS_GATE_ED25519_PEM_B64) return null;
  const pem = atob(env.HORUS_GATE_ED25519_PEM_B64);
  const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  return crypto.subtle.importKey("pkcs8", unb64(body), { name: "Ed25519" }, true, ["sign"]);
}

export function buildBody(text, nowMs) {
  const ev = evaluateZp(text);
  const zp_checks = {};
  for (const id of ZP_RULE_IDS) {
    const r = ev[id];
    zp_checks[id] = { rule_id: id, violation_count: r.violation_count, passed: r.passed, first: r.first === null ? null : Array.from(r.first).slice(0, 200).join("") };
  }
  zp_checks.utf8_bom_count = ev.utf8_bom_count;
  zp_checks.html_entity_count = ev.html_entity_count;
  return {
    schema_version: "1.1.0",
    gate_id: "GATE-ZP-MACRO",
    evaluated_at_utc: new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
    zp_checks,
    macro_slots: MACRO_SLOTS,
  };
}

// `pinned` exists only so tests can exercise the PASS path with a throwaway key; the route never passes it.
export async function handleGateEvaluate(req, env, nowMs, tokenOkFn, pinned = G1_PUBKEY_B64U) {
  if (req.method !== "POST") return res({ error: "method_not_allowed" }, 405);
  if (!(await tokenOkFn(req, env))) return res({ error: "forbidden" }, 403);
  if (Number(req.headers.get("content-length") || 0) > MAX) return res({ error: "too_large" }, 413);
  const raw = await req.arrayBuffer();
  if (raw.byteLength === 0 || raw.byteLength > MAX) return res({ error: "bad_size" }, 413);
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw); }
  catch { return res({ error: "invalid_utf8" }, 422); }
  let key;
  try { key = await loadKey(env); } catch { return res({ error: "gate_key_unusable" }, 503); }
  if (!key) return res({ error: "gate_key_missing" }, 503);

  const body = buildBody(text, nowMs);
  const allPass = ZP_RULE_IDS.every((id) => body.zp_checks[id].passed);
  // Does the secret's key match the pinned g1 key? If not, nothing here is trusted.
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const matches = jwk.x === pinned;
  const verdict = !matches ? "RB-SIG" : allPass ? "PASS" : "FAIL_HARD_STOP";
  const toSign = { ...body, verdict };
  const sig = b64u(await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(canonical(toSign))));
  return res({ ...toSign, horus_signature: { key_id: "g1", pinned_pubkey_b64u: G1_PUBKEY_B64U, signature_b64u: sig, verified: matches } });
}
