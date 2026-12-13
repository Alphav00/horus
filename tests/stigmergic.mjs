import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { writeFileSync, unlinkSync } from "node:fs";
import worker from "../worker/src/worker.js";
import { canonical } from "../worker/src/envelope.js";

if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

function mkEnv() {
  const kv = new Map();
  return {
    kv,
    HORUS: {
      get: async (k, o) => {
        const v = kv.get(k);
        if (v === undefined) return null;
        if (o && o.type === "arrayBuffer") {
          return typeof v === "string" ? new TextEncoder().encode(v).buffer : v;
        }
        return typeof v === "string" ? v : new TextDecoder().decode(v);
      },
      put: async (k, v) => {
        kv.set(k, v);
      },
    },
    PREFIX_SALT: "test-salt-123",
    HORUS_PUBLISH_TOKEN: "test-publish-token",
  };
}

const ctx = { waitUntil() {} };
const authH = { authorization: "Bearer test-publish-token", "content-type": "application/json" };
const sha256hex = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");

function makeKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "jwk" }).x;
  return { privateKey, pubRaw };
}

async function call(env, method, path, body = null, headers = {}) {
  const req = new Request("https://horus.pathofphi.com" + path, {
    method,
    headers,
    body: body === null ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  const res = await worker.fetch(req, env, ctx);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, headers: res.headers, body: json, text };
}

const env = mkEnv();
const now = Math.floor(Date.now() / 1000);
const { privateKey, pubRaw } = makeKeypair();
await env.HORUS.put("agent:gemini-spark", pubRaw);

// 1. Fail-closed auth & ZP-01 placeholder guard
let r = await call(env, "POST", "/v1/signals", { agent_id: "gemini-spark", topic: "horus/test" }, { "content-type": "application/json" });
assert.equal(r.status, 403);

r = await call(env, "POST", "/v1/signals", { agent_id: "gemini-spark", topic: "horus/test", payload: { note: "[TBD]" } }, authH);
assert.equal(r.status, 422);
assert.equal(r.body.gate, "ZP-01");

// 2. Empty board & Ed25519-signed SEND with h3_watch_bell
r = await call(env, "GET", "/v1/signals/board");
assert.equal(r.status, 200);
assert.equal(r.body.head_seq, 0);
assert.equal(r.body.serialization, "1:1:1:1:1");

const payload1 = { msg: "beacon online" };
const payload1Sha = sha256hex(Buffer.from(canonical(payload1), "utf8"));
const sig1 = crypto.sign(null, Buffer.from(`${now}|POST|/v1/signals|${payload1Sha}`, "utf8"), privateKey).toString("base64url");

r = await call(env, "POST", "/v1/signals", {
  agent_id: "gemini-spark",
  topic: "horus/stigmergic/board",
  light: "GpFl3W",
  auth_mode: "ed25519",
  ts: now,
  sig: sig1,
  payload: payload1,
  expected_prev_sha256: "0".repeat(64),
  h3_watch_bell: {
    v: "h3",
    seq: 1381,
    exp: now + 300,
    light: "GpFl3W",
    period_s: 120,
    range: "mesh",
    use: "relay",
    map: "lat/01",
    h: "Bgr-j6MAVxHF1UG7NmueSw",
  },
}, authH);
assert.equal(r.status, 201);
assert.equal(r.body.seq, 1);
assert.equal(r.body.state, "ACTIVE");
assert.match(r.headers.get("x-horus-audit-receipt"), /^rcpt_[0-9a-f]{12}$/);
const sigId1 = r.body.signal_id;

// Validate generated signal against Draft 2020-12 schema
writeFileSync("/tmp/horus_sig_test.json", JSON.stringify(r.body));
execFileSync("python3", ["contracts/check_stigmergic.py", "--schema", "stigmergic-network", "/tmp/horus_sig_test.json"]);
unlinkSync("/tmp/horus_sig_test.json");

// 3. 1:1:1:1:1 serialization conflict on stale expected_prev_sha256
r = await call(env, "POST", "/v1/signals", {
  agent_id: "gemini-spark",
  topic: "horus/stigmergic/board",
  expected_prev_sha256: "0".repeat(64),
}, authH);
assert.equal(r.status, 409);
assert.equal(r.body.error, "serialization_conflict");

// 4. Real-time signal retraction -> 410 fail-closed, append-only board
r = await call(env, "POST", `/v1/signals/${sigId1}/retract`, {
  reason: "Operator halt override",
  override_active_state: true,
}, authH);
assert.equal(r.status, 410);
assert.equal(r.body.state, "RETRACTED");
assert.equal(r.body.light, "FR");
assert.equal(r.body.fail_closed, true);
assert.equal(r.body.seq, 2);

// Duplicate retract rejected
r = await call(env, "POST", `/v1/signals/${sigId1}/retract`, { reason: "Again" }, authH);
assert.equal(r.status, 409);

// 5. Real-time state toggle (ACTIVE -> HEAVE_TO -> ACTIVE)
r = await call(env, "POST", "/v1/signals/toggle", {
  agent_id: "gemini-spark",
  state: "ACTIVE",
  light: "GpFl3W",
}, authH);
assert.equal(r.status, 200);
assert.equal(r.body.state, "ACTIVE");
assert.equal(r.body.seq, 3);

r = await call(env, "POST", "/v1/signals/toggle", {
  agent_id: "gemini-spark",
  state: "HEAVE_TO",
}, authH);
assert.equal(r.status, 409);
assert.equal(r.body.state, "HEAVE_TO");
assert.equal(r.body.light, "FR");
assert.equal(r.body.fail_closed, true);
assert.equal(r.body.seq, 4);

const boardRes = await call(env, "GET", "/v1/signals/board");
assert.equal(boardRes.body.head_seq, 4);
assert.equal(boardRes.body.entries.length, 4);

// 6. Context Cluster Calcification (Ed25519-signed, CAS /v1/artifacts & /v1/manifests, anti-drift)
const nodeBytes = Buffer.from("console.log('horus');\n", "utf8");
const nodeSha = sha256hex(nodeBytes);
const nodes = [{ node_id: "worker/src/stigmergic.js", sha256: nodeSha, sha256_12: nodeSha.slice(0, 12), bytes: nodeBytes.byteLength }];
const artifactBody = canonical({
  schema_version: 1,
  epoch_seq: 1381,
  serialization: "1:1:1:1:1",
  nodes,
  created_at: now,
});
const edSig = crypto.sign(null, Buffer.from(artifactBody, "utf8"), privateKey).toString("base64url");

// Anti-drift skew guard
r = await call(env, "POST", "/v1/clusters/calcify", {
  epoch_seq: 1381,
  nodes,
  created_at: now - 500,
  max_skew_s: 300,
}, authH);
assert.equal(r.status, 409);
assert.equal(r.body.error, "drift_detected");

// Valid calcification
r = await call(env, "POST", "/v1/clusters/calcify", {
  epoch_seq: 1381,
  nodes,
  created_at: now,
  max_skew_s: 300,
  pubkey_b64u: pubRaw,
  ed25519_sig: edSig,
  verify_sig: true,
}, authH);
assert.equal(r.status, 201);
assert.match(r.body.artifact_path, /^\/v1\/artifacts\/[0-9a-f]{64}\.json$/);
assert.match(r.body.manifest_path, /^\/v1\/manifests\/[0-9a-f]{64}$/);
assert.equal(r.body.sha256_12, r.body.artifact_sha256.slice(0, 12));

writeFileSync("/tmp/horus_cls_test.json", JSON.stringify(r.body));
execFileSync("python3", ["contracts/check_stigmergic.py", "--schema", "context-cluster", "/tmp/horus_cls_test.json"]);
unlinkSync("/tmp/horus_cls_test.json");

// Verify CAS GET endpoints serve the calcified artifact and manifest
const artRes = await call(env, "GET", r.body.artifact_path);
assert.equal(artRes.status, 200);
assert.equal(artRes.headers.get("x-content-sha256"), r.body.artifact_sha256);

const manRes = await call(env, "GET", r.body.manifest_path);
assert.equal(manRes.status, 200);
assert.equal(manRes.headers.get("x-content-sha256"), r.body.manifest_sha256);

// Verify GET /v1/clusters/<id> integrity check & tamper detection
const clsRes = await call(env, "GET", `/v1/clusters/${r.body.cluster_id}`);
assert.equal(clsRes.status, 200);

await env.HORUS.put(`cas/artifacts/${r.body.artifact_sha256}.json`, '{"tampered":true}');
const tamperedRes = await call(env, "GET", `/v1/clusters/${r.body.cluster_id}`);
assert.equal(tamperedRes.status, 409);
assert.equal(tamperedRes.body.error, "drift_detected");

console.log("STIGMERGIC_AND_CALCIFICATION_ALL_PASS");
