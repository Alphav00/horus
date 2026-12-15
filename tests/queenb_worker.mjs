import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILD_DIR = path.join(__dirname, "build");
mkdirSync(BUILD_DIR, { recursive: true });
const BUNDLE_PATH = path.join(BUILD_DIR, "queenb_bundle.mjs");
const ENTRY_SRC = `
  export { default as worker } from ${JSON.stringify(path.resolve(__dirname, "../worker/src/worker.js"))};
  export { handleQueenbDrop, canonicalizeJcs, buildQueenbPreimage } from ${JSON.stringify(path.resolve(__dirname, "../worker/src/queenb.js"))};
  export { mint } from ${JSON.stringify(path.resolve(__dirname, "../worker/src/converge.js"))};
`;
execFileSync("npx", ["--no-install", "esbuild", "--bundle", "--format=esm", "--loader=js", `--outfile=${BUNDLE_PATH}`], {
  input: ENTRY_SRC,
  stdio: ["pipe", "pipe", "pipe"],
});
const { worker, handleQueenbDrop, canonicalizeJcs, buildQueenbPreimage, mint } = await import(pathToFileURL(BUNDLE_PATH).href);

if (!globalThis.crypto) globalThis.crypto = crypto.webcrypto;
if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

const NOW = Math.floor(Date.parse("2026-12-13T14:00:30Z") / 1000);
const IAT = "2026-12-13T14:00:00Z";
const DATE_STR = "2026-12-13";
const ctx = { waitUntil() {} };
const sha256Hex = (s) => crypto.createHash("sha256").update(s).digest("hex");

function mkEnv({ light = "GpFl3W", seq = 1384, exp = NOW + 3600, omitAlias = false } = {}) {
  const kv = new Map();
  const putCalls = [];
  if (!omitAlias) {
    kv.set(
      "alias",
      JSON.stringify({
        gate: { seq, exp },
        character: { light },
      })
    );
  }
  return {
    kv,
    putCalls,
    HORUS: {
      get: async (k, o) => {
        const v = kv.get(k);
        if (v === undefined) return null;
        if (o && o.type === "arrayBuffer") {
          return typeof v === "string" ? new TextEncoder().encode(v).buffer : v;
        }
        return typeof v === "string" ? v : new TextDecoder().decode(v);
      },
      put: async (k, v, opts) => {
        putCalls.push({ k, opts });
        kv.set(k, v);
      },
    },
    PREFIX_SALT: "test-salt-123",
    HORUS_PUBLISH_TOKEN: "test-publish-token",
    CONVERGE_KEY: Buffer.from("0123456789abcdef0123456789abcdef").toString("base64url"),
  };
}

const tokenOk = async (req, env) => {
  const h = req.headers.get("authorization") || "";
  return Boolean(env.HORUS_PUBLISH_TOKEN && h === `Bearer ${env.HORUS_PUBLISH_TOKEN}`);
};

function makeDraft(overrides = {}) {
  return {
    classification: "durable_invariant",
    title: "QueenB Dead Depot staging draft verification",
    delta_markdown: "Verified durable update ready for Weaver staging queue drafting.",
    evidence_receipts: ["sha256_12:0f771ae604c0", "PR#29"],
    prining_hint: null,
    ...overrides,
  };
}

function makeEnvelope(overrides = {}) {
  const draft = makeDraft(overrides.draft_payload || {});
  const payloadSha = sha256Hex(Buffer.from(canonicalizeJcs(draft), "utf8"));
  const base = {
    schema_version: "queenb.drop.v1",
    drop_id: payloadSha.slice(0, 12),
    payload_sha256: payloadSha,
    epoch_binding: {
      seq: 1384,
      light: "GpFl3W",
      iat: IAT,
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
      linear_ref: "HOL-349",
      ttl_seconds: 604800,
    },
    draft_payload: draft,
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
    draft_payload: draft,
    hygiene_assertions: { ...base.hygiene_assertions, ...(overrides.hygiene_assertions || {}) },
  };
}

let passed = 0;

// 1. Disallowed HTTP methods return 405 with Allow: POST
for (const method of ["GET", "PUT", "DELETE", "PATCH"]) {
  const env = mkEnv();
  const r = await worker.fetch(new Request("https://horus.pathofphi.com/v1/queenb/drop", { method }), env, ctx);
  assert.equal(r.status, 405, `${method} must return 405`);
  assert.equal(r.headers.get("allow"), "POST");
  passed += 1;
}

// 2. Enforce <= 16,384 UTF-8 byte outer ceiling (413) — including multi-byte UTF-8 under 8000 chars
{
  const env = mkEnv();
  const bigMarkdown = "\u{1F680}".repeat(4200); // 4200 code points, 16,800 UTF-8 bytes
  const body = JSON.stringify(makeEnvelope({ draft_payload: { delta_markdown: bigMarkdown } }));
  assert.ok(Buffer.byteLength(body, "utf8") > 16384);
  const r = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token", "content-type": "application/json" },
      body,
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(r.status, 413);
  assert.equal(env.putCalls.length, 0);
  passed += 1;
}

// 3. Light allowlist & fail-closed epoch checks (423 HEAVE_TO on FR / missing alias; 409 lag; 410 stale iat)
{
  const rFr = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token" },
      body: JSON.stringify(makeEnvelope()),
    }),
    mkEnv({ light: "FR" }),
    NOW,
    tokenOk
  );
  assert.equal(rFr.status, 423);
  assert.equal((await rFr.json()).action, "HEAVE_TO");

  const rNoAlias = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token" },
      body: JSON.stringify(makeEnvelope()),
    }),
    mkEnv({ omitAlias: true }),
    NOW,
    tokenOk
  );
  assert.equal(rNoAlias.status, 423);

  const rLag = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token" },
      body: JSON.stringify(makeEnvelope({ epoch_binding: { seq: 1380 } })),
    }),
    mkEnv({ seq: 1384 }),
    NOW,
    tokenOk
  );
  assert.equal(rLag.status, 409);

  const rStale = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token" },
      body: JSON.stringify(makeEnvelope()),
    }),
    mkEnv(),
    NOW + 200,
    tokenOk
  );
  assert.equal(rStale.status, 410);
  passed += 1;
}

// 4. Schema isolation: MEMORY.md target, k1/k2 key_id, and pruning_candidate without hint -> 400
{
  const env = mkEnv();
  const cases = [
    makeEnvelope({ routing: { target_staging_queue: "MEMORY.md" } }),
    makeEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "k1", signature: "A".repeat(86) } }),
    makeEnvelope({ seat_attestation: { auth_mode: "ed25519", sig_alg: "ed25519", key_id: "K2", signature: "A".repeat(86) } }),
    makeEnvelope({ draft_payload: { classification: "pruning_candidate", pruning_hint: null } }),
  ];
  for (const c of cases) {
    const r = await handleQueenbDrop(
      new Request("https://horus.pathofphi.com/v1/queenb/drop", {
        method: "POST",
        headers: { authorization: "Bearer test-publish-token" },
        body: JSON.stringify(c),
      }),
      env,
      NOW,
      tokenOk
    );
    assert.equal(r.status, 400);
  }
  passed += 1;
}

// 5. Sibling hash check, ZP placeholder, HTML entity, and secret scan -> 422
{
  const env = mkEnv();
  const badDropId = makeEnvelope({ drop_id: "000000000000" });
  const badZp = makeEnvelope({ draft_payload: { delta_markdown: "Pending <INSERT_RECEIPT> before merge." } });
  const badEntity = makeEnvelope({ draft_payload: { delta_markdown: "Fish &amp; chips in staging note." } });
  const badSecret = makeEnvelope({ draft_payload: { delta_markdown: "Token leaked: ghp_1234567890abcdef1234567890abcdef" } });

  for (const c of [badDropId, badZp, badEntity, badSecret]) {
    const r = await handleQueenbDrop(
      new Request("https://horus.pathofphi.com/v1/queenb/drop", {
        method: "POST",
        headers: { authorization: "Bearer test-publish-token" },
        body: JSON.stringify(c),
      }),
      env,
      NOW,
      tokenOk
    );
    assert.equal(r.status, 422);
  }
  assert.equal(env.putCalls.length, 0);
  passed += 1;
}

// 6. Ed25519 10-field preimage verification + seat-separation binding + 7-day KV TTL (201)
{
  const env = mkEnv();
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "jwk" }).x;
  env.kv.set(
    "seat_key:oly-gem-001-ed25519",
    JSON.stringify({ agent_id: "OLY-GEM-001", role: "Builder", public_key_b64u: pubRaw })
  );

  const edEnv = makeEnvelope({
    seat_attestation: {
      auth_mode: "ed25519",
      sig_alg: "ed25519",
      key_id: "oly-gem-001-ed25519",
      signature: null,
    },
  });
  const preimage = buildQueenbPreimage(edEnv);
  edEnv.seat_attestation.signature = crypto.sign(null, Buffer.from(preimage, "utf8"), privateKey).toString("base64url");

  const rOk = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(edEnv),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rOk.status, 201);
  const body = await rOk.json();
  assert.equal(body.status, "stored");
  assert.equal(body.drop_id, edEnv.drop_id);
  assert.equal(body.kv_key, `queenb:drop:${DATE_STR}:${edEnv.drop_id}`);
  assert.equal(body.ttl_seconds, 604800);
  assert.equal(env.putCalls.length, 1);
  assert.deepEqual(env.putCalls[0].opts, { expirationTtl: 604800 });

  // Seat separation: same key cannot attest a different role (e.g. Weaver)
  const wrongRoleEnv = makeEnvelope({
    seat_attestation: {
      agent_id: "OLY-GEM-001",
      role: "Weaver",
      auth_mode: "ed25519",
      sig_alg: "ed25519",
      key_id: "oly-gem-001-ed25519",
      signature: null,
    },
  });
  wrongRoleEnv.seat_attestation.signature = crypto
    .sign(null, Buffer.from(buildQueenbPreimage(wrongRoleEnv), "utf8"), privateKey)
    .toString("base64url");
  const rWrongRole = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      body: JSON.stringify(wrongRoleEnv),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rWrongRole.status, 403);
  passed += 1;
}

// 7. Bearer token auth_mode (403 on bad token, 201 on valid token)
{
  const env = mkEnv();
  const rBad = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer wrong-token" },
      body: JSON.stringify(makeEnvelope()),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rBad.status, 403);

  const rOk = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token" },
      body: JSON.stringify(makeEnvelope()),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rOk.status, 201);
  passed += 1;
}

// 8. Layer 4 converge_token auth_mode (401 on bad token, 201 on minted token)
{
  const env = mkEnv();
  const minted = await mint(env, "builder_seat", NOW);
  assert.ok(minted && minted.token);

  const convEnv = makeEnvelope({
    seat_attestation: {
      auth_mode: "converge_token",
      sig_alg: "none",
      key_id: null,
      signature: null,
    },
  });

  const rBad = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: {
        "x-horus-converge-guest": "builder_seat",
        "x-horus-converge-token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
      body: JSON.stringify(convEnv),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rBad.status, 401);

  const rOk = await handleQueenbDrop(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: {
        "x-horus-converge-guest": "builder_seat",
        "x-horus-converge-token": minted.token,
      },
      body: JSON.stringify(convEnv),
    }),
    env,
    NOW,
    tokenOk
  );
  assert.equal(rOk.status, 201);
  passed += 1;
}

// 9. Worker router integration check via worker.fetch (using current wall-clock iat)
{
  const nowReal = Math.floor(Date.now() / 1000);
  const iatReal = new Date(nowReal * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const env = mkEnv({ exp: nowReal + 3600 });
  const liveEnv = makeEnvelope({ epoch_binding: { iat: iatReal } });
  const r = await worker.fetch(
    new Request("https://horus.pathofphi.com/v1/queenb/drop", {
      method: "POST",
      headers: { authorization: "Bearer test-publish-token", "content-type": "application/json" },
      body: JSON.stringify(liveEnv),
    }),
    env,
    ctx
  );
  assert.equal(r.status, 201);
  passed += 1;
}

console.log(`QUEENB_WORKER_ALL_PASS checks=${passed}`);
