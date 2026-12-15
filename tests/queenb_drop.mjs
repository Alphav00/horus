import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SCHEMA_PATH = path.join(ROOT, "contracts", "queenb-drop.v1.schema.json");

const sha256Hex = (input) => crypto.createHash("sha256").update(input).digest("hex");

// RFC 8785 (JCS) deterministic canonical JSON serializer
function canonicalizeJcs(value) {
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

function buildPreimage(envelope) {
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

function validateSchemaBatch(instances) {
  const pyScript = `
import json, sys, jsonschema
schema_path = sys.argv[1]
with open(schema_path, "r", encoding="utf-8") as f:
    schema = json.load(f)
jsonschema.Draft202012Validator.check_schema(schema)
validator = jsonschema.Draft202012Validator(schema)
instances = json.loads(sys.stdin.read())
results = []
for idx, inst in enumerate(instances):
    errs = [e.message for e in validator.iter_errors(inst)]
    results.append({"index": idx, "valid": len(errs) == 0, "errors": errs[:3]})
print(json.dumps(results))
`;
  const out = execFileSync("python3", ["-c", pyScript, SCHEMA_PATH], {
    input: JSON.stringify(instances),
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  });
  return JSON.parse(out);
}

function assertSiblingIntegrity(envelope) {
  const canonicalPayload = canonicalizeJcs(envelope.draft_payload);
  const expectedSha = sha256Hex(Buffer.from(canonicalPayload, "utf8"));
  assert.equal(envelope.payload_sha256, expectedSha, "payload_sha256 must match JCS SHA-256");
  assert.equal(
    envelope.drop_id,
    envelope.payload_sha256.slice(0, 12),
    "drop_id must equal payload_sha256.slice(0, 12)"
  );
}

let passed = 0;

// 1. Contract byte parity, zero BOM, Draft 2020-12 meta-schema validity
{
  const schemaBytes = readFileSync(SCHEMA_PATH);
  assert.equal(schemaBytes.length, 11025, "schema byte count must be 11025");
  assert.equal(sha256Hex(schemaBytes).slice(0, 12), "10e8a04e396a", "schema sha256_12 mismatch");
  assert.notEqual(schemaBytes[0], 0xef, "schema must not have UTF-8 BOM");
  const schemaText = schemaBytes.toString("utf8");
  assert.ok(!/&(?:amp|lt|gt|quot|apos|nbsp);/.test(schemaText), "schema must have zero HTML entities");
  const metaCheck = validateSchemaBatch([]);
  assert.deepEqual(metaCheck, []);
  passed += 1;
}

// 2. Normative RFC 8785 (JCS) test vector (Section 3.1)
const normativeDraftUnsorted = {
  title: "QueenB Dead Depot staging draft verification",
  pruning_hint: null,
  evidence_receipts: ["sha256_12:0f771ae604c0", "PR#12"],
  delta_markdown: "Verified durable update ready for Weaver staging queue drafting.",
  classification: "durable_invariant",
};
const EXPECTED_PAYLOAD_SHA256 = "a80db7dc21cd1a8ee6f215c44b36f4130bd57b8469f20a9ce18f5c031731f697";
const EXPECTED_DROP_ID = "a80db7dc21cd";

{
  const canonical = canonicalizeJcs(normativeDraftUnsorted);
  const actualSha = sha256Hex(Buffer.from(canonical, "utf8"));
  assert.equal(actualSha, EXPECTED_PAYLOAD_SHA256);
  assert.equal(actualSha.slice(0, 12), EXPECTED_DROP_ID);
  passed += 1;
}

// Helper to build a valid base envelope
function makeBaseEnvelope(overrides = {}) {
  const base = {
    schema_version: "queenb.drop.v1",
    drop_id: EXPECTED_DROP_ID,
    payload_sha256: EXPECTED_PAYLOAD_SHA256,
    epoch_binding: {
      seq: 1384,
      light: "GpFl3W",
      iat: "2026-12-13T14:00:00Z",
      max_beacon_lag: 3,
    },
    seat_attestation: {
      agent_id: "OLY-GEM-001",
      role: "Builder",
      model_seat: "Gemini Neon",
      auth_mode: "bearer_token",
      sig_alg: "none",
      key_id: null,
      signature: null,
    },
    routing: {
      sector: "queenb",
      target_staging_queue: "STAGING_spark_audit_hbb.md",
      linear_ref: "HOL-348",
      ttl_seconds: 604800,
    },
    draft_payload: structuredClone(normativeDraftUnsorted),
    hygiene_assertions: {
      zero_html_entities: true,
      zero_placeholders: true,
      zero_pii_or_secrets: true,
      data_only_inert: true,
    },
  };
  return {
    ...base,
    ...overrides,
    epoch_binding: { ...base.epoch_binding, ...(overrides.epoch_binding || {}) },
    seat_attestation: { ...base.seat_attestation, ...(overrides.seat_attestation || {}) },
    routing: { ...base.routing, ...(overrides.routing || {}) },
    draft_payload: { ...base.draft_payload, ...(overrides.draft_payload || {}) },
    hygiene_assertions: { ...base.hygiene_assertions, ...(overrides.hygiene_assertions || {}) },
  };
}

// 3. Both positive auth modes (ed25519 + bearer_token/none) & Ed25519 preimage verification
const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const edEnvelope = makeBaseEnvelope({
  seat_attestation: {
    auth_mode: "ed25519",
    sig_alg: "ed25519",
    key_id: "oly-gem-001-ed25519",
    signature: null,
  },
});
const preimage = buildPreimage(edEnvelope);
const edSig = crypto.sign(null, Buffer.from(preimage, "utf8"), privateKey).toString("base64url");
assert.match(edSig, /^[A-Za-z0-9_-]{86}$/);
edEnvelope.seat_attestation.signature = edSig;

assert.equal(
  crypto.verify(null, Buffer.from(preimage, "utf8"), publicKey, Buffer.from(edSig, "base64url")),
  true,
  "Ed25519 preimage signature must verify"
);

const bearerEnvelope = makeBaseEnvelope();

// 4. Sibling check (drop_id !== payload_sha256.slice(0, 12))
{
  const mismatched = makeBaseEnvelope({ drop_id: "000000000000" });
  assert.throws(() => assertSiblingIntegrity(mismatched), /drop_id must equal/);
  assertSiblingIntegrity(edEnvelope);
  assertSiblingIntegrity(bearerEnvelope);
  passed += 1;
}

// 5. All 13 negative probes + 2 positive modes validated in one Draft 2020-12 batch
const straySig = "A".repeat(86);
const negativeProbes = [
  { name: "1. MEMORY.md target", env: makeBaseEnvelope({ routing: { target_staging_queue: "MEMORY.md" } }) },
  { name: "2. light: FR", env: makeBaseEnvelope({ epoch_binding: { light: "FR" } }) },
  { name: "3. key_id: k1", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "k1", signature: straySig } }) },
  { name: "4. key_id: k2", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "k2", signature: straySig } }) },
  { name: "5. key_id: K1", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "K1", signature: straySig } }) },
  { name: "6. ed25519 missing sig", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "oly-gem-001-ed25519", signature: null } }) },
  { name: "7. bearer_token + ed25519 null sig", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "bearer_token", sig_alg: "ed25519", key_id: "oly-gem-001-ed25519", signature: null } }) },
  { name: "8. sig_alg: none + stray sig", env: makeBaseEnvelope({ seat_attestation: { auth_mode: "bearer_token", sig_alg: "none", key_id: null, signature: straySig } }) },
  { name: "9. sector: relay", env: makeBaseEnvelope({ routing: { sector: "relay" } }) },
  { name: "10. max_beacon_lag: 4", env: makeBaseEnvelope({ epoch_binding: { max_beacon_lag: 4 } }) },
  { name: "11. pruning_candidate with null pruning_hint", env: makeBaseEnvelope({ draft_payload: { classification: "pruning_candidate", pruning_hint: null } }) },
  { name: "12. non-UTC iat offset", env: makeBaseEnvelope({ epoch_binding: { iat: "2026-12-13T14:00:00-05:00" } }) },
  { name: "13. delta_markdown > 8000 chars", env: makeBaseEnvelope({ draft_payload: { delta_markdown: "x".repeat(8001) } }) },
];

const batchInputs = [edEnvelope, bearerEnvelope, ...negativeProbes.map((p) => p.env)];
const batchResults = validateSchemaBatch(batchInputs);

assert.equal(batchResults[0].valid, true, `ed25519 positive mode failed: ${batchResults[0].errors.join("; ")}`);
passed += 1;
assert.equal(batchResults[1].valid, true, `bearer_token/none positive mode failed: ${batchResults[1].errors.join("; ")}`);
passed += 1;

for (let i = 0; i < negativeProbes.length; i += 1) {
  const res = batchResults[i + 2];
  assert.equal(res.valid, false, `Negative probe '${negativeProbes[i].name}' unexpectedly passed schema validation`);
  passed += 1;
}

console.log(`QUEENB_DROP_ALL_PASS checks=${passed} positive_auth_modes=2 negative_probes=${negativeProbes.length}`);
