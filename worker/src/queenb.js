import { liveState, ACTIVE_LIGHTS, verify as verifyConverge } from "./converge.js";
import { findZpViolation, ZP_RULE_IDS } from "./zp.js";

export const QUEENB_MAX_BYTES = 16384;
export const QUEENB_MAX_BEACON_LAG = 3;
export const QUEENB_IAT_WINDOW_S = 120;
export const QUEENB_MIN_TTL_S = 3600;
export const QUEENB_MAX_TTL_S = 604800;

const ROLES = new Set(["Builder", "Debugger", "Researcher", "Auditor", "Weaver", "Orchestrator"]);
const AUTH_MODES = new Set(["ed25519", "bearer_token", "converge_token"]);
const SIG_ALGS = new Set(["ed25519", "none"]);
const STAGING_QUEUES = new Set([
  "STAGING_spark_audit_hbb.md",
  "STAGING_synthesis_thu.md",
  "STAGING_synthesis_sun.md",
  "STAGING_trajectory_weekly.md",
]);
const CLASSIFICATIONS = new Set([
  "durable_invariant",
  "spec_delta",
  "resolved_blocker",
  "architectural_decision",
  "operational_constraint",
  "pruning_candidate",
]);

const HEX12_RE = /^[a-f0-9]{12}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const UTC_Z_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const AGENT_ID_RE = /^[A-Z0-9][A-Z0-9._-]{1,63}$/;
const KEY_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const K12_RE = /^[kK][12]$/;
const SIG_RE = /^[A-Za-z0-9_-]{86}$/;
const LINEAR_REF_RE = /^(HOL|CHI|HEP)-[0-9]{1,6}$/;

const SECRET_PATTERNS = [
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\bHORUS_PUBLISH_TOKEN\s*[:=]\s*\S+/,
  /\bBearer\s+[A-Za-z0-9._-]{24,}\b/,
];

const SAFE_HEADERS = {
  "content-security-policy": "sandbox; default-src 'none'",
  "x-content-type-options": "nosniff",
  "access-control-allow-origin": "*",
  "cache-control": "no-store",
};

const jsonRes = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...SAFE_HEADERS, ...extra },
  });

const cpLen = (s) => [...s].length;
const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const hasOnlyKeys = (obj, allowed) => Object.keys(obj).every((k) => allowed.has(k));

const b64uToBytes = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

const toHex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// RFC 8785 (JCS) deterministic canonical JSON serializer
export function canonicalizeJcs(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalizeJcs).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canonicalizeJcs(value[k]))
      .join(",") +
    "}"
  );
}

export function buildQueenbPreimage(envelope) {
  return [
    "queenb.drop.v1",
    envelope.payload_sha256,
    String(envelope.epoch_binding.seq),
    envelope.epoch_binding.light,
    envelope.epoch_binding.iat,
    envelope.seat_attestation.agent_id,
    envelope.seat_attestation.role,
    envelope.routing.sector,
    envelope.routing.target_staging_queue,
    String(envelope.routing.ttl_seconds),
  ].join("|");
}

function parseUtcSeconds(iat) {
  if (typeof iat !== "string" || !UTC_Z_RE.test(iat)) return null;
  const ms = Date.parse(iat);
  if (!Number.isFinite(ms)) return null;
  // Ensure normalized ISO matches input (rejects e.g. 2026-02-31T00:00:00Z rollover)
  const norm = new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  if (norm !== iat) return null;
  return Math.floor(ms / 1000);
}

export function validateQueenbEnvelope(env) {
  const topKeys = new Set([
    "schema_version",
    "drop_id",
    "payload_sha256",
    "epoch_binding",
    "seat_attestation",
    "routing",
    "draft_payload",
    "hygiene_assertions",
  ]);
  if (!isPlainObject(env) || !hasOnlyKeys(env, topKeys) || Object.keys(env).length !== topKeys.size) {
    return "invalid_top_level_shape";
  }
  if (env.schema_version !== "queenb.drop.v1") return "invalid_schema_version";
  if (typeof env.drop_id !== "string" || !HEX12_RE.test(env.drop_id)) return "invalid_drop_id";
  if (typeof env.payload_sha256 !== "string" || !HEX64_RE.test(env.payload_sha256)) return "invalid_payload_sha256";

  // epoch_binding
  const eb = env.epoch_binding;
  const ebKeys = new Set(["seq", "light", "iat", "max_beacon_lag"]);
  if (!isPlainObject(eb) || !hasOnlyKeys(eb, ebKeys) || Object.keys(eb).length !== ebKeys.size) {
    return "invalid_epoch_binding_shape";
  }
  if (!Number.isInteger(eb.seq) || eb.seq < 1) return "invalid_epoch_seq";
  if (typeof eb.light !== "string" || !ACTIVE_LIGHTS.includes(eb.light)) return "invalid_epoch_light";
  if (parseUtcSeconds(eb.iat) === null) return "invalid_epoch_iat";
  if (!Number.isInteger(eb.max_beacon_lag) || eb.max_beacon_lag < 0 || eb.max_beacon_lag > QUEENB_MAX_BEACON_LAG) {
    return "invalid_max_beacon_lag";
  }

  // seat_attestation
  const sa = env.seat_attestation;
  const saKeys = new Set(["agent_id", "role", "model_seat", "auth_mode", "sig_alg", "key_id", "signature"]);
  if (!isPlainObject(sa) || !hasOnlyKeys(sa, saKeys) || Object.keys(sa).length !== saKeys.size) {
    return "invalid_seat_attestation_shape";
  }
  if (typeof sa.agent_id !== "string" || !AGENT_ID_RE.test(sa.agent_id)) return "invalid_agent_id";
  if (typeof sa.role !== "string" || !ROLES.has(sa.role)) return "invalid_role";
  if (typeof sa.model_seat !== "string" || cpLen(sa.model_seat) < 2 || cpLen(sa.model_seat) > 64) {
    return "invalid_model_seat";
  }
  if (typeof sa.auth_mode !== "string" || !AUTH_MODES.has(sa.auth_mode)) return "invalid_auth_mode";
  if (typeof sa.sig_alg !== "string" || !SIG_ALGS.has(sa.sig_alg)) return "invalid_sig_alg";
  if (sa.key_id !== null && (typeof sa.key_id !== "string" || !KEY_ID_RE.test(sa.key_id) || K12_RE.test(sa.key_id))) {
    return "invalid_key_id";
  }
  if (sa.signature !== null && (typeof sa.signature !== "string" || !SIG_RE.test(sa.signature))) {
    return "invalid_signature_format";
  }
  if (sa.auth_mode === "ed25519" && sa.sig_alg !== "ed25519") return "ed25519_requires_sig_alg";
  if (sa.sig_alg === "ed25519" && (sa.key_id === null || sa.signature === null)) return "ed25519_requires_key_and_sig";
  if (sa.sig_alg === "none" && (sa.key_id !== null || sa.signature !== null)) return "none_requires_null_key_and_sig";

  // routing
  const rt = env.routing;
  const rtKeys = new Set(["sector", "target_staging_queue", "linear_ref", "ttl_seconds"]);
  if (!isPlainObject(rt) || !hasOnlyKeys(rt, rtKeys) || Object.keys(rt).length !== rtKeys.size) {
    return "invalid_routing_shape";
  }
  if (rt.sector !== "queenb") return "invalid_sector";
  if (typeof rt.target_staging_queue !== "string" || !STAGING_QUEUES.has(rt.target_staging_queue)) {
    return "invalid_target_staging_queue";
  }
  if (rt.linear_ref !== null && (typeof rt.linear_ref !== "string" || !LINEAR_REF_RE.test(rt.linear_ref))) {
    return "invalid_linear_ref";
  }
  if (!Number.isInteger(rt.ttl_seconds) || rt.ttl_seconds < QUEENB_MIN_TTL_S || rt.ttl_seconds > QUEENB_MAX_TTL_S) {
    return "invalid_ttl_seconds";
  }

  // draft_payload
  const dp = env.draft_payload;
  const dpKeys = new Set(["classification", "title", "delta_markdown", "evidence_receipts", "pruning_hint"]);
  if (!isPlainObject(dp) || !hasOnlyKeys(dp, dpKeys) || Object.keys(dp).length !== dpKeys.size) {
    return "invalid_draft_payload_shape";
  }
  if (typeof dp.classification !== "string" || !CLASSIFICATIONS.has(dp.classification)) {
    return "invalid_classification";
  }
  if (typeof dp.title !== "string" || cpLen(dp.title) < 5 || cpLen(dp.title) > 140) return "invalid_title";
  if (typeof dp.delta_markdown !== "string" || cpLen(dp.delta_markdown) < 10 || cpLen(dp.delta_markdown) > 8000) {
    return "invalid_delta_markdown_length";
  }
  if (!Array.isArray(dp.evidence_receipts) || dp.evidence_receipts.length < 1 || dp.evidence_receipts.length > 20) {
    return "invalid_evidence_receipts";
  }
  const seenReceipts = new Set();
  for (const item of dp.evidence_receipts) {
    if (typeof item !== "string" || cpLen(item) < 3 || cpLen(item) > 200 || seenReceipts.has(item)) {
      return "invalid_evidence_receipt_item";
    }
    seenReceipts.add(item);
  }
  if (dp.pruning_hint !== null && (typeof dp.pruning_hint !== "string" || cpLen(dp.pruning_hint) < 3 || cpLen(dp.pruning_hint) > 240)) {
    return "invalid_pruning_hint";
  }
  if (dp.classification === "pruning_candidate" && dp.pruning_hint === null) {
    return "pruning_candidate_requires_hint";
  }

  // hygiene_assertions
  const ha = env.hygiene_assertions;
  const haKeys = new Set(["zero_html_entities", "zero_placeholders", "zero_pii_or_secrets", "data_only_inert"]);
  if (!isPlainObject(ha) || !hasOnlyKeys(ha, haKeys) || Object.keys(ha).length !== haKeys.size) {
    return "invalid_hygiene_assertions_shape";
  }
  for (const k of haKeys) {
    if (ha[k] !== true) return `hygiene_assertion_false:${k}`;
  }

  return null;
}

function scanHygiene(draftPayload) {
  const fields = [draftPayload.title, draftPayload.delta_markdown];
  if (typeof draftPayload.pruning_hint === "string") fields.push(draftPayload.pruning_hint);
  for (const text of fields) {
    const zp = findZpViolation(text, ZP_RULE_IDS);
    if (!zp.ok) {
      return { ok: false, error: "placeholder_detected", gate: zp.gate, match: zp.match };
    }
    for (const re of SECRET_PATTERNS) {
      if (re.test(text)) {
        return { ok: false, error: "secret_detected" };
      }
    }
  }
  return { ok: true };
}

async function verifySeatEd25519(env, envelope) {
  const { key_id, agent_id, role, signature } = envelope.seat_attestation;
  if (!key_id || K12_RE.test(key_id)) return { ok: false, status: 403, error: "forbidden_chart_key" };

  let rawKeyRecord = await env.HORUS.get(`seat_key:${key_id}`);
  if (!rawKeyRecord) {
    rawKeyRecord = await env.HORUS.get(`agent:${agent_id}`);
  }
  if (!rawKeyRecord) return { ok: false, status: 401, error: "unknown_seat_key" };

  let pubB64u = rawKeyRecord;
  if (rawKeyRecord.trim().startsWith("{")) {
    try {
      const rec = JSON.parse(rawKeyRecord);
      if (rec.agent_id && rec.agent_id !== agent_id) return { ok: false, status: 403, error: "seat_agent_mismatch" };
      if (rec.role && rec.role !== role) return { ok: false, status: 403, error: "seat_role_mismatch" };
      pubB64u = rec.public_key_b64u || rec.pub || "";
    } catch {
      return { ok: false, status: 401, error: "invalid_seat_key_record" };
    }
  }

  const msg = new TextEncoder().encode(buildQueenbPreimage(envelope));
  try {
    const key = await crypto.subtle.importKey("raw", b64uToBytes(pubB64u), { name: "Ed25519" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("Ed25519", key, b64uToBytes(signature), msg);
    return valid ? { ok: true } : { ok: false, status: 401, error: "bad_signature" };
  } catch {
    return { ok: false, status: 401, error: "bad_signature" };
  }
}

export async function handleQueenbDrop(req, env, now = Math.floor(Date.now() / 1000), tokenOkFn) {
  if (req.method !== "POST") {
    return jsonRes({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }

  // 1. Enforce raw request body byteLength <= 16,384 UTF-8 bytes
  const contentLen = req.headers.get("content-length");
  if (contentLen !== null && Number(contentLen) > QUEENB_MAX_BYTES) {
    return jsonRes({ error: "payload_too_large", max_bytes: QUEENB_MAX_BYTES }, 413);
  }
  const bodyBuf = await req.arrayBuffer();
  if (bodyBuf.byteLength > QUEENB_MAX_BYTES) {
    return jsonRes({ error: "payload_too_large", max_bytes: QUEENB_MAX_BYTES }, 413);
  }
  if (bodyBuf.byteLength === 0) {
    return jsonRes({ error: "empty_body" }, 400);
  }

  let rawText;
  try {
    rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bodyBuf);
  } catch {
    return jsonRes({ error: "invalid_utf8" }, 400);
  }

  let envelope;
  try {
    envelope = JSON.parse(rawText);
  } catch {
    return jsonRes({ error: "bad_json" }, 400);
  }

  // 2. Verify active Horus light, seq lag <= 3, and |now - iat| <= 120s (fail-closed)
  const live = await liveState(env);
  if (!live) {
    return jsonRes({ error: "unverified_epoch", action: "REJECT_UNVERIFIED" }, 423);
  }
  if (live.light === "FR") {
    return jsonRes({ error: "heave_to", action: "HEAVE_TO", light: live.light }, 423);
  }
  if (!ACTIVE_LIGHTS.includes(live.light)) {
    return jsonRes({ error: "unverified_light", action: "REJECT_UNVERIFIED", light: live.light }, 423);
  }
  if (live.exp <= now) {
    return jsonRes({ error: "epoch_expired", action: "ABORT_STALE" }, 410);
  }

  // Pre-schema light/lag/iat gate so FR / lag / expiry return spec status codes (423 / 409 / 410)
  const eb = envelope?.epoch_binding;
  if (eb && typeof eb === "object") {
    if (eb.light === "FR") {
      return jsonRes({ error: "heave_to", action: "HEAVE_TO", light: "FR" }, 423);
    }
    if (Number.isInteger(eb.seq)) {
      const lag = live.seq - eb.seq;
      if (lag < 0 || lag > QUEENB_MAX_BEACON_LAG) {
        return jsonRes({ error: "seq_lag_exceeded", action: "ABORT_STALE", live_seq: live.seq, drop_seq: eb.seq }, 409);
      }
    }
    const iatSec = parseUtcSeconds(eb.iat);
    if (iatSec !== null && Math.abs(now - iatSec) > QUEENB_IAT_WINDOW_S) {
      return jsonRes({ error: "iat_out_of_window", action: "ABORT_STALE", max_skew_s: QUEENB_IAT_WINDOW_S }, 410);
    }
  }

  // 3. Validate JSON envelope against queenb-drop.v1.schema.json (v1.0.0-r2)
  const schemaErr = validateQueenbEnvelope(envelope);
  if (schemaErr) {
    return jsonRes({ error: "schema_validation_failed", detail: schemaErr }, 400);
  }

  // 4. Recompute RFC 8785 (JCS) SHA-256(draft_payload) and assert sibling integrity
  const canonicalPayload = canonicalizeJcs(envelope.draft_payload);
  const computedSha = toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalPayload)));
  if (computedSha !== envelope.payload_sha256) {
    return jsonRes({ error: "payload_hash_mismatch" }, 422);
  }
  if (envelope.drop_id !== envelope.payload_sha256.slice(0, 12)) {
    return jsonRes({ error: "drop_id_mismatch" }, 422);
  }

  // 5. Verify seat authentication & seat-separation checks
  const { auth_mode } = envelope.seat_attestation;
  if (auth_mode === "ed25519") {
    const sigCheck = await verifySeatEd25519(env, envelope);
    if (!sigCheck.ok) {
      return jsonRes({ error: sigCheck.error }, sigCheck.status);
    }
  } else if (auth_mode === "bearer_token") {
    if (!tokenOkFn || !(await tokenOkFn(req, env))) {
      return jsonRes({ error: "forbidden" }, 403);
    }
  } else if (auth_mode === "converge_token") {
    const url = new URL(req.url);
    const guest = (req.headers.get("x-horus-converge-guest") || url.searchParams.get("g") || "").trim();
    const token = (req.headers.get("x-horus-converge-token") || url.searchParams.get("t") || "").trim();
    if (!env.CONVERGE_KEY) {
      return jsonRes({ error: "converge_misconfigured" }, 503);
    }
    const verified = await verifyConverge(env, guest, token, now);
    if (!verified) {
      return jsonRes({ error: "invalid_converge_token" }, 401);
    }
  } else {
    return jsonRes({ error: "unsupported_auth_mode" }, 400);
  }

  // 6. Scan delta_markdown (and title/pruning_hint) for ZP, HTML entities, and secret patterns
  const hygiene = scanHygiene(envelope.draft_payload);
  if (!hygiene.ok) {
    return jsonRes(hygiene, 422);
  }

  // 7. Write blob to KV key queenb:drop:<YYYY-MM-DD>:<drop_id> with 7-day max TTL
  const dateStr = new Date(now * 1000).toISOString().slice(0, 10);
  const kvKey = `queenb:drop:${dateStr}:${envelope.drop_id}`;
  const ttl = envelope.routing.ttl_seconds;
  await env.HORUS.put(kvKey, JSON.stringify(envelope), { expirationTtl: ttl });

  const expiresAt = new Date((now + ttl) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  return jsonRes(
    {
      status: "stored",
      drop_id: envelope.drop_id,
      payload_sha256: envelope.payload_sha256,
      kv_key: kvKey,
      ttl_seconds: ttl,
      expires_at: expiresAt,
    },
    201
  );
}
