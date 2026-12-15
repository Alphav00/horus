/**
 * Adversarial & Normative Test Suite for queenb-drop.v1 (WO-QUEENB-1.0.1)
 *
 * Verifies:
 *  - RFC 8785 (JCS) normative test vector (Section 3.1 of queenb-spec-v0.2.md)
 *  - 2/2 positive envelopes (ed25519 + bearer_token/none) against both
 *    contracts/queenb_drop.mjs and JSON Schema Draft 2020-12
 *  - 13/13 adversarial negative probes covering all H1-L2 invariants and Hard Fences
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  buildSigningPreimage,
  canonicalizeJcs,
  computePayloadSha256,
  verifyDropEnvelope,
} from "../contracts/queenb_drop.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const schemaPath = path.join(root, "contracts", "queenb-drop.v1.schema.json");

// Batch Draft 2020-12 JSON Schema validation via Python jsonschema==4.26.0
function validateDraft202012Batch(docs) {
  const pyScript = `
import json, sys
from pathlib import Path
from jsonschema import Draft202012Validator

schema = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
docs = json.load(sys.stdin)
out = []
for doc in docs:
    errs = [e.message for e in validator.iter_errors(doc)]
    out.append({"valid": len(errs) == 0, "errors": errs})
print(json.dumps(out))
`;
  const raw = execFileSync("python3", ["-c", pyScript, schemaPath], {
    input: JSON.stringify(docs),
    encoding: "utf8",
  });
  return JSON.parse(raw);
}

function makeSeatKey() {
  return crypto.generateKeyPairSync("ed25519");
}

function signEnvelope(envelope, privateKey) {
  const preimage = Buffer.from(buildSigningPreimage(envelope), "utf8");
  const sig = crypto.sign(null, preimage, privateKey).toString("base64url");
  assert.equal(sig.length, 86);
  envelope.seat_attestation.signature = sig;
  return envelope;
}

const NOW_ISO = "2026-12-15T12:55:00Z";
const NOW_MS = Date.parse(NOW_ISO);

// Normative RFC 8785 (JCS) test vector from queenb-spec-v0.2.md Section 3.1
// Deliberately supply unsorted keys to prove JCS recursive key sorting.
const VECTOR_DRAFT_PAYLOAD_UNSORTED = {
  title: "QueenB Dead Depot staging draft verification",
  pruning_hint: null,
  evidence_receipts: ["sha256_12:0f771ae604c0", "PR#12"],
  delta_markdown: "Verified durable update ready for Weaver staging queue drafting.",
  classification: "durable_invariant",
};
const EXPECTED_VECTOR_SHA256 =
  "a80db7dc21cd1a8ee6f215c44b36f4130bd57b8469f20a9ce18f5c031731f697";
const EXPECTED_VECTOR_DROP_ID = "a80db7dc21cd";

assert.equal(computePayloadSha256(VECTOR_DRAFT_PAYLOAD_UNSORTED), EXPECTED_VECTOR_SHA256);
assert.equal(
  canonicalizeJcs(VECTOR_DRAFT_PAYLOAD_UNSORTED),
  '{"classification":"durable_invariant","delta_markdown":"Verified durable update ready for Weaver staging queue drafting.","evidence_receipts":["sha256_12:0f771ae604c0","PR#12"],"pruning_hint":null,"title":"QueenB Dead Depot staging draft verification"}',
);

const seatKey = makeSeatKey();

function makeBaseSignedEnvelope() {
  const payloadSha = computePayloadSha256(VECTOR_DRAFT_PAYLOAD_UNSORTED);
  const env = {
    schema_version: "queenb.drop.v1",
    drop_id: payloadSha.slice(0, 12),
    payload_sha256: payloadSha,
    epoch_binding: {
      seq: 1384,
      light: "GpFl3W",
      iat: NOW_ISO,
      max_beacon_lag: 3,
    },
    seat_attestation: {
      agent_id: "OLY-GEM-001",
      role: "Builder",
      model_seat: "Gemini Neon",
      auth_mode: "ed25519",
      sig_alg: "ed25519",
      key_id: "seat-gem-01",
      signature: "A".repeat(86),
    },
    routing: {
      sector: "queenb",
      target_staging_queue: "STAGING_spark_audit_hbb.md",
      linear_ref: "HOL-347",
      ttl_seconds: 604800,
    },
    draft_payload: structuredClone(VECTOR_DRAFT_PAYLOAD_UNSORTED),
    hygiene_assertions: {
      zero_html_entities: true,
      zero_placeholders: true,
      zero_pii_or_secrets: true,
      data_only_inert: true,
    },
  };
  return signEnvelope(env, seatKey.privateKey);
}

// ---------------------------------------------------------------------------
// 2/2 Positive Cases
// ---------------------------------------------------------------------------
const pos1 = makeBaseSignedEnvelope();
assert.equal(pos1.drop_id, EXPECTED_VECTOR_DROP_ID);
assert.equal(pos1.payload_sha256, EXPECTED_VECTOR_SHA256);

const pos2Draft = {
  classification: "pruning_candidate",
  title: "Prune superseded QueenB v0.1 spec reference",
  delta_markdown: "Supersedes queenb-spec-v0.1.md after v0.2 and v1.0.0-r2 acceptance.",
  evidence_receipts: ["sha256_12:10e8a04e396a", "HOL-347"],
  pruning_hint: "Remove legacy queenb-spec-v0.1.md pointer in MEMORY.md",
};
const pos2Sha = computePayloadSha256(pos2Draft);
const pos2 = {
  schema_version: "queenb.drop.v1",
  drop_id: pos2Sha.slice(0, 12),
  payload_sha256: pos2Sha,
  epoch_binding: {
    seq: 1385,
    light: "IsoW",
    iat: NOW_ISO,
    max_beacon_lag: 0,
  },
  seat_attestation: {
    agent_id: "GWS-ORCH-001",
    role: "Orchestrator",
    model_seat: "Claude Opus",
    auth_mode: "bearer_token",
    sig_alg: "none",
    key_id: null,
    signature: null,
  },
  routing: {
    sector: "queenb",
    target_staging_queue: "STAGING_synthesis_thu.md",
    linear_ref: "HOL-347",
    ttl_seconds: 3600,
  },
  draft_payload: pos2Draft,
  hygiene_assertions: {
    zero_html_entities: true,
    zero_placeholders: true,
    zero_pii_or_secrets: true,
    data_only_inert: true,
  },
};

const positives = [pos1, pos2];
const posSchemaResults = validateDraft202012Batch(positives);
for (let i = 0; i < positives.length; i++) {
  assert.equal(posSchemaResults[i].valid, true, `Pos-${i + 1} Draft 2020-12 failed: ${posSchemaResults[i].errors}`);
  const res = verifyDropEnvelope(positives[i], {
    nowMs: NOW_MS,
    publicKey: positives[i].seat_attestation.sig_alg === "ed25519" ? seatKey.publicKey : undefined,
  });
  assert.equal(res.ok, true, `Pos-${i + 1} verifyDropEnvelope failed: ${res.errors}`);
}

// ---------------------------------------------------------------------------
// 13/13 Adversarial Negative Probes (H1-L2 + Hard Fences)
// ---------------------------------------------------------------------------
const probes = [];

// Probe 1 (H1): Signed routing tamper after Ed25519 signing
{
  const doc = makeBaseSignedEnvelope();
  doc.routing.target_staging_queue = "STAGING_synthesis_sun.md";
  probes.push({ name: "P01_H1_signed_routing_tamper", doc, expectSchemaInvalid: false });
}

// Probe 2 (H1): Seat binding tamper after Ed25519 signing
{
  const doc = makeBaseSignedEnvelope();
  doc.seat_attestation.role = "Auditor";
  probes.push({ name: "P02_H1_seat_binding_tamper", doc, expectSchemaInvalid: false });
}

// Probe 3 (H2): Canonical JCS payload_sha256 mismatch
{
  const doc = makeBaseSignedEnvelope();
  doc.draft_payload.title = "Tampered title after hashing";
  probes.push({ name: "P03_H2_jcs_hash_mismatch", doc, expectSchemaInvalid: false });
}

// Probe 4 (L2): Sibling drop_id !== payload_sha256.slice(0, 12)
{
  const doc = makeBaseSignedEnvelope();
  doc.drop_id = "deadbeefcafe";
  probes.push({ name: "P04_L2_drop_id_sibling_mismatch", doc, expectSchemaInvalid: false });
}

// Probe 5 (M1): Chart key k1/k2 case-bypass attempt (K1)
{
  const doc = makeBaseSignedEnvelope();
  doc.seat_attestation.key_id = "K1";
  probes.push({ name: "P05_M1_chart_key_case_bypass", doc, expectSchemaInvalid: true });
}

// Probe 6 (M2): auth_mode 'ed25519' with sig_alg 'none'
{
  const doc = makeBaseSignedEnvelope();
  doc.seat_attestation.sig_alg = "none";
  probes.push({ name: "P06_M2_asymmetric_ed25519_none", doc, expectSchemaInvalid: true });
}

// Probe 7 (M2): sig_alg 'none' with non-null key_id
{
  const doc = structuredClone(pos2);
  doc.seat_attestation.key_id = "seat-gem-01";
  probes.push({ name: "P07_M2_none_with_non_null_key_id", doc, expectSchemaInvalid: true });
}

// Probe 8 (M3): Multi-byte UTF-8 envelope > 16,384 bytes (5,500 3-byte chars = 16,500 bytes, <= 8,000 code points)
{
  const doc = structuredClone(pos2);
  doc.draft_payload.delta_markdown = "\u2603".repeat(5500);
  doc.payload_sha256 = computePayloadSha256(doc.draft_payload);
  doc.drop_id = doc.payload_sha256.slice(0, 12);
  probes.push({ name: "P08_M3_utf8_16384_byte_ceiling", doc, expectSchemaInvalid: false });
}

// Probe 9 (L1): pruning_candidate with null pruning_hint
{
  const doc = structuredClone(pos2);
  doc.draft_payload.pruning_hint = null;
  doc.payload_sha256 = computePayloadSha256(doc.draft_payload);
  doc.drop_id = doc.payload_sha256.slice(0, 12);
  probes.push({ name: "P09_L1_pruning_candidate_null_hint", doc, expectSchemaInvalid: true });
}

// Probe 10 (L2): Non-UTC offset iat (plus stale > 120s check)
{
  const doc = structuredClone(pos2);
  doc.epoch_binding.iat = "2026-12-15T07:55:00-05:00";
  probes.push({ name: "P10_L2_non_utc_iat_offset", doc, expectSchemaInvalid: true });
}

// Probe 11 (Hard Fence): MEMORY.md target_staging_queue isolation
{
  const doc = structuredClone(pos2);
  doc.routing.target_staging_queue = "MEMORY.md";
  probes.push({ name: "P11_FENCE_memory_md_unreachable", doc, expectSchemaInvalid: true });
}

// Probe 12 (Hard Fence): FR (HEAVE_TO) light excluded
{
  const doc = structuredClone(pos2);
  doc.epoch_binding.light = "FR";
  probes.push({ name: "P12_FENCE_fr_light_heave_to", doc, expectSchemaInvalid: true });
}

// Probe 13 (Hard Fence): hygiene_assertions.data_only_inert false
{
  const doc = structuredClone(pos2);
  doc.hygiene_assertions.data_only_inert = false;
  probes.push({ name: "P13_FENCE_inert_assertion_false", doc, expectSchemaInvalid: true });
}

assert.equal(probes.length, 13, "Must have exactly 13 adversarial probes");

const probeSchemaResults = validateDraft202012Batch(probes.map((p) => p.doc));
for (let i = 0; i < probes.length; i++) {
  const p = probes[i];
  if (p.expectSchemaInvalid) {
    assert.equal(probeSchemaResults[i].valid, false, `${p.name} should fail Draft 2020-12 schema`);
  }
  const res = verifyDropEnvelope(p.doc, {
    nowMs: NOW_MS,
    publicKey: p.doc.seat_attestation.sig_alg === "ed25519" ? seatKey.publicKey : undefined,
  });
  assert.equal(res.ok, false, `${p.name} must be blocked by verifyDropEnvelope`);
}

// Additional M1 / L2 / M3 edge assertions
for (const badKey of ["k1", "K1", "k2", "K2"]) {
  const d = makeBaseSignedEnvelope();
  d.seat_attestation.key_id = badKey;
  assert.equal(verifyDropEnvelope(d).ok, false, `M1 failed to block ${badKey}`);
}
{
  const staleDoc = structuredClone(pos2);
  staleDoc.epoch_binding.iat = "2026-12-15T12:50:00Z"; // 300s skew > 120s
  assert.equal(verifyDropEnvelope(staleDoc, { nowMs: NOW_MS }).ok, false, "L2 failed to block 300s skew");
}

console.log(
  "queenb_drop: 2/2 positive pass, " + probes.length + "/" + probes.length + " adversarial probes blocked, RFC 8785 JCS vector " + EXPECTED_VECTOR_DROP_ID + " ok",
);
