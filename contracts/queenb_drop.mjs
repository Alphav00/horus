/**
 * QueenB Dead Depot Drop Contract (queenb.drop.v1)
 *
 * Implements normative RFC 8785 (JCS) canonicalization, 10-field domain-separated
 * Ed25519 signing preimage construction, and fail-closed H1-L2 invariant checks
 * matching contracts/queenb-drop.v1.schema.json (v1.0.0-r2).
 */
import crypto from "node:crypto";

export const SCHEMA_VERSION = "queenb.drop.v1";
export const MAX_ENVELOPE_BYTES = 16384;
export const MAX_DELTA_CODE_POINTS = 8000;
export const MAX_IAT_SKEW_SECONDS = 120;
export const MAX_BEACON_LAG = 3;

export const ALLOWED_LIGHTS = new Set(["GpFl3W", "IsoW", "VQ", "OcW"]);
export const ALLOWED_ROLES = new Set([
  "Builder",
  "Debugger",
  "Researcher",
  "Auditor",
  "Weaver",
  "Orchestrator",
]);
export const ALLOWED_AUTH_MODES = new Set(["ed25519", "bearer_token", "converge_token"]);
export const ALLOWED_SIG_ALGS = new Set(["ed25519", "none"]);
export const ALLOWED_STAGING_QUEUES = new Set([
  "STAGING_spark_audit_hbb.md",
  "STAGING_synthesis_thu.md",
  "STAGING_synthesis_sun.md",
  "STAGING_trajectory_weekly.md",
]);
export const ALLOWED_CLASSIFICATIONS = new Set([
  "durable_invariant",
  "spec_delta",
  "resolved_blocker",
  "architectural_decision",
  "operational_constraint",
  "pruning_candidate",
]);

const RE_HEX_12 = /^[a-f0-9]{12}$/;
const RE_HEX_64 = /^[a-f0-9]{64}$/;
const RE_UTC_Z = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RE_AGENT_ID = /^[A-Z0-9][A-Z0-9._-]{1,63}$/;
const RE_KEY_ID = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const RE_CHART_KEY = /^[kK][12]$/;
const RE_SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const RE_LINEAR_REF = /^(HOL|CHI|HEP)-[0-9]{1,6}$/;

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function codePointLength(str) {
  let count = 0;
  for (const _ch of str) {
    count += 1;
  }
  return count;
}

/**
 * RFC 8785 (JCS) deterministic JSON serialization.
 * Sorts object keys by UTF-16 code unit order recursively, emits compact JSON
 * with zero insignificant whitespace, and rejects non-finite numbers.
 */
export function canonicalizeJcs(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("JCS cannot serialize non-finite numbers");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJcs(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(JSON.stringify(k) + ":" + canonicalizeJcs(value[k]));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new TypeError(`Unsupported type for JCS: ${typeof value}`);
}

export function computePayloadSha256(draftPayload) {
  const canonical = canonicalizeJcs(draftPayload);
  return crypto.createHash("sha256").update(Buffer.from(canonical, "utf8")).digest("hex");
}

export function buildSigningPreimage(envelope) {
  const eb = envelope.epoch_binding;
  const sa = envelope.seat_attestation;
  const rt = envelope.routing;
  return [
    SCHEMA_VERSION,
    envelope.payload_sha256,
    String(eb.seq),
    eb.light,
    eb.iat,
    sa.agent_id,
    sa.role,
    rt.sector,
    rt.target_staging_queue,
    String(rt.ttl_seconds),
  ].join("|");
}

function checkExactKeys(obj, requiredKeys, label, errors) {
  for (const k of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) {
      errors.push(`${label}: missing required key '${k}'`);
    }
  }
  for (const k of Object.keys(obj)) {
    if (!requiredKeys.includes(k)) {
      errors.push(`${label}: unexpected property '${k}'`);
    }
  }
}

/**
 * Validates a queenb.drop.v1 envelope against all schema rules and H1-L2 invariants.
 * Options:
 *   - rawBytes: Buffer | string (optional raw payload to enforce 16,384-byte UTF-8 ceiling)
 *   - nowMs: number (optional epoch ms to enforce |now - iat| <= 120s)
 *   - publicKey: crypto.KeyObject | string | Buffer (optional Ed25519 public key for sig_alg === "ed25519")
 */
export function verifyDropEnvelope(envelope, options = {}) {
  const errors = [];

  if (options.rawBytes !== undefined) {
    const byteLen = Buffer.isBuffer(options.rawBytes)
      ? options.rawBytes.length
      : Buffer.byteLength(String(options.rawBytes), "utf8");
    const maxBytes = MAX_ENVELOPE_BYTES;
    if (byteLen > maxBytes) {
      errors.push(`envelope_bytes: ${byteLen} exceeds ${maxBytes} UTF-8 byte ceiling (M3)`);
    }
  } else if (isPlainObject(envelope)) {
    const serializedBytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
    const maxBytes = MAX_ENVELOPE_BYTES;
    if (serializedBytes > maxBytes) {
      errors.push(`envelope_bytes: ${serializedBytes} exceeds ${maxBytes} UTF-8 byte ceiling (M3)`);
    }
  }

  if (!isPlainObject(envelope)) {
    return { ok: false, errors: ["root: envelope must be a plain object"] };
  }

  checkExactKeys(
    envelope,
    [
      "schema_version",
      "drop_id",
      "payload_sha256",
      "epoch_binding",
      "seat_attestation",
      "routing",
      "draft_payload",
      "hygiene_assertions",
    ],
    "root",
    errors,
  );

  if (envelope.schema_version !== SCHEMA_VERSION) {
    errors.push("schema_version: must be '" + SCHEMA_VERSION + "'");
  }
  if (typeof envelope.drop_id !== "string" || !RE_HEX_12.test(envelope.drop_id)) {
    errors.push("drop_id: must be 12 lowercase hex characters");
  }
  if (typeof envelope.payload_sha256 !== "string" || !RE_HEX_64.test(envelope.payload_sha256)) {
    errors.push("payload_sha256: must be 64 lowercase hex characters");
  }
  if (
    typeof envelope.drop_id === "string" &&
    typeof envelope.payload_sha256 === "string" &&
    envelope.drop_id !== envelope.payload_sha256.slice(0, 12)
  ) {
    errors.push("drop_id: must equal payload_sha256.slice(0, 12) (L2)");
  }

  // epoch_binding
  const eb = envelope.epoch_binding;
  if (!isPlainObject(eb)) {
    errors.push("epoch_binding: must be an object");
  } else {
    checkExactKeys(eb, ["seq", "light", "iat", "max_beacon_lag"], "epoch_binding", errors);
    if (!Number.isInteger(eb.seq) || eb.seq < 1) {
      errors.push("epoch_binding.seq: must be integer >= 1");
    }
    if (typeof eb.light !== "string" || !ALLOWED_LIGHTS.has(eb.light)) {
      errors.push("epoch_binding.light: must be in active allowlist (GpFl3W, IsoW, VQ, OcW)");
    }
    if (typeof eb.iat !== "string" || !RE_UTC_Z.test(eb.iat) || Number.isNaN(Date.parse(eb.iat))) {
      errors.push("epoch_binding.iat: must be strict UTC Z RFC 3339 timestamp (L2)");
    } else if (typeof options.nowMs === "number") {
      const skewSec = Math.abs(options.nowMs - Date.parse(eb.iat)) / 1000;
      const maxSkew = MAX_IAT_SKEW_SECONDS;
      if (skewSec > maxSkew) {
        errors.push(`epoch_binding.iat: skew ${skewSec.toFixed(1)}s exceeds ${maxSkew}s (L2)`);
      }
    }
    if (!Number.isInteger(eb.max_beacon_lag) || eb.max_beacon_lag < 0 || eb.max_beacon_lag > MAX_BEACON_LAG) {
      errors.push("epoch_binding.max_beacon_lag: must be integer 0..3");
    }
  }

  // seat_attestation
  const sa = envelope.seat_attestation;
  if (!isPlainObject(sa)) {
    errors.push("seat_attestation: must be an object");
  } else {
    checkExactKeys(
      sa,
      ["agent_id", "role", "model_seat", "auth_mode", "sig_alg", "key_id", "signature"],
      "seat_attestation",
      errors,
    );
    if (typeof sa.agent_id !== "string" || !RE_AGENT_ID.test(sa.agent_id)) {
      errors.push("seat_attestation.agent_id: invalid format");
    }
    if (typeof sa.role !== "string" || !ALLOWED_ROLES.has(sa.role)) {
      errors.push("seat_attestation.role: invalid 6-role value");
    }
    if (typeof sa.model_seat !== "string" || codePointLength(sa.model_seat) < 2 || codePointLength(sa.model_seat) > 64) {
      errors.push("seat_attestation.model_seat: must be 2..64 code points");
    }
    if (typeof sa.auth_mode !== "string" || !ALLOWED_AUTH_MODES.has(sa.auth_mode)) {
      errors.push("seat_attestation.auth_mode: invalid auth_mode");
    }
    if (typeof sa.sig_alg !== "string" || !ALLOWED_SIG_ALGS.has(sa.sig_alg)) {
      errors.push("seat_attestation.sig_alg: invalid sig_alg");
    }
    if (sa.key_id !== null) {
      if (typeof sa.key_id !== "string" || !RE_KEY_ID.test(sa.key_id) || RE_CHART_KEY.test(sa.key_id)) {
        errors.push("seat_attestation.key_id: must be lowercase non-k1/k2 key_id (M1)");
      }
    }
    if (sa.signature !== null && (typeof sa.signature !== "string" || !RE_SIGNATURE.test(sa.signature))) {
      errors.push("seat_attestation.signature: must be 86-char unpadded base64url");
    }
    if (sa.auth_mode === "ed25519" && sa.sig_alg !== "ed25519") {
      errors.push("seat_attestation: auth_mode 'ed25519' requires sig_alg 'ed25519' (M2)");
    }
    if (sa.sig_alg === "ed25519") {
      if (typeof sa.key_id !== "string" || typeof sa.signature !== "string") {
        errors.push("seat_attestation: sig_alg 'ed25519' requires non-null key_id and signature (M2)");
      }
    } else if (sa.sig_alg === "none") {
      if (sa.key_id !== null || sa.signature !== null) {
        errors.push("seat_attestation: sig_alg 'none' requires key_id: null and signature: null (M2)");
      }
    }
  }

  // routing
  const rt = envelope.routing;
  if (!isPlainObject(rt)) {
    errors.push("routing: must be an object");
  } else {
    checkExactKeys(rt, ["sector", "target_staging_queue", "linear_ref", "ttl_seconds"], "routing", errors);
    if (rt.sector !== "queenb") {
      errors.push("routing.sector: must be 'queenb'");
    }
    if (typeof rt.target_staging_queue !== "string" || !ALLOWED_STAGING_QUEUES.has(rt.target_staging_queue)) {
      errors.push("routing.target_staging_queue: must be in STAGING_*.md allowlist");
    }
    if (rt.linear_ref !== null && (typeof rt.linear_ref !== "string" || !RE_LINEAR_REF.test(rt.linear_ref))) {
      errors.push("routing.linear_ref: must be null or ^(HOL|CHI|HEP)-[0-9]{1,6}$");
    }
    if (!Number.isInteger(rt.ttl_seconds) || rt.ttl_seconds < 3600 || rt.ttl_seconds > 604800) {
      errors.push("routing.ttl_seconds: must be integer 3600..604800");
    }
  }

  // draft_payload
  const dp = envelope.draft_payload;
  if (!isPlainObject(dp)) {
    errors.push("draft_payload: must be an object");
  } else {
    checkExactKeys(
      dp,
      ["classification", "title", "delta_markdown", "evidence_receipts", "pruning_hint"],
      "draft_payload",
      errors,
    );
    if (typeof dp.classification !== "string" || !ALLOWED_CLASSIFICATIONS.has(dp.classification)) {
      errors.push("draft_payload.classification: invalid classification");
    }
    if (typeof dp.title !== "string" || codePointLength(dp.title) < 5 || codePointLength(dp.title) > 140) {
      errors.push("draft_payload.title: must be 5..140 code points");
    }
    const maxCodePoints = MAX_DELTA_CODE_POINTS;
    if (
      typeof dp.delta_markdown !== "string" ||
      codePointLength(dp.delta_markdown) < 10 ||
      codePointLength(dp.delta_markdown) > maxCodePoints
    ) {
      errors.push(`draft_payload.delta_markdown: must be 10..${maxCodePoints} code points (M3)`);
    }
    if (!Array.isArray(dp.evidence_receipts) || dp.evidence_receipts.length < 1 || dp.evidence_receipts.length > 20) {
      errors.push("draft_payload.evidence_receipts: must have 1..20 items");
    } else {
      const seen = new Set();
      for (const item of dp.evidence_receipts) {
        if (typeof item !== "string" || codePointLength(item) < 3 || codePointLength(item) > 200) {
          errors.push("draft_payload.evidence_receipts: each item must be 3..200 code points");
          break;
        }
        if (seen.has(item)) {
          errors.push("draft_payload.evidence_receipts: items must be unique");
          break;
        }
        seen.add(item);
      }
    }
    if (dp.pruning_hint !== null) {
      if (
        typeof dp.pruning_hint !== "string" ||
        codePointLength(dp.pruning_hint) < 3 ||
        codePointLength(dp.pruning_hint) > 240
      ) {
        errors.push("draft_payload.pruning_hint: must be null or 3..240 code points");
      }
    }
    if (dp.classification === "pruning_candidate" && typeof dp.pruning_hint !== "string") {
      errors.push("draft_payload.pruning_hint: must be non-null string when classification is 'pruning_candidate' (L1)");
    }

    // H2: RFC 8785 JCS hash verification
    try {
      const computedSha256 = computePayloadSha256(dp);
      if (computedSha256 !== envelope.payload_sha256) {
        errors.push(`payload_sha256: mismatch (expected ${computedSha256}, got ${envelope.payload_sha256}) (H2)`);
      }
    } catch (err) {
      errors.push(`draft_payload: JCS canonicalization failed: ${err.message}`);
    }
  }

  // hygiene_assertions
  const ha = envelope.hygiene_assertions;
  if (!isPlainObject(ha)) {
    errors.push("hygiene_assertions: must be an object");
  } else {
    checkExactKeys(
      ha,
      ["zero_html_entities", "zero_placeholders", "zero_pii_or_secrets", "data_only_inert"],
      "hygiene_assertions",
      errors,
    );
    for (const flag of ["zero_html_entities", "zero_placeholders", "zero_pii_or_secrets", "data_only_inert"]) {
      if (ha[flag] !== true) {
        errors.push(`hygiene_assertions.${flag}: must be true`);
      }
    }
  }

  // H1: Cryptographic Ed25519 signature verification when publicKey is supplied
  if (
    errors.length === 0 &&
    sa.sig_alg === "ed25519" &&
    options.publicKey !== undefined
  ) {
    const preimage = Buffer.from(buildSigningPreimage(envelope), "utf8");
    const sigBytes = Buffer.from(sa.signature, "base64url");
    const valid = crypto.verify(null, preimage, options.publicKey, sigBytes);
    if (!valid) {
      errors.push("seat_attestation.signature: Ed25519 verification failed over 10-field preimage (H1)");
    }
  }

  return { ok: errors.length === 0, errors };
}
