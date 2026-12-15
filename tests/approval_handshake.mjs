import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { writeFileSync, unlinkSync } from "node:fs";
import worker from "../worker/src/worker.js";
import { handleHandshake } from "../worker/src/approval_handshake.js";

if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

function mkEnv() {
  const kv = new Map();
  const putCalls = [];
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

const ctx = { waitUntil() {} };
const authH = { authorization: "Bearer test-publish-token" };
const sha256hex = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");

function makeDeviceKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "jwk" }).x; // base64url 32 bytes
  return { privateKey, pubRaw };
}

function signHeaders(agent, privateKey, method, path, bodyStr, ts) {
  const bodyBytes = Buffer.from(bodyStr, "utf8");
  const msg = Buffer.from(`${ts}|${method}|${path}|${sha256hex(bodyBytes)}`, "utf8");
  const sig = crypto.sign(null, msg, privateKey).toString("base64url");
  return {
    "x-horus-agent": agent,
    "x-horus-ts": String(ts),
    "x-horus-sig": sig,
  };
}

// 1. Fail-closed auth & validation on POST /v1/approvals (handshake)
{
  const env = mkEnv();
  const payload = JSON.stringify({
    repo: "Alphav00/horus",
    pr_number: 10,
    sha256_12: "0123456789ab",
    requester_seat: "builder",
    summary: "Merge Approval Handshake Module",
    ttl_sec: 900,
  });

  // Unauthenticated -> 403
  const rUnauth = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: payload,
  }), env, ctx);
  assert.equal(rUnauth.status, 403);

  // ZP-01 placeholder -> 422
  const rZp = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { ...authH, "content-type": "application/json" },
    body: JSON.stringify({
      repo: "Alphav00/horus",
      pr_number: 10,
      sha256_12: "0123456789ab",
      requester_seat: "builder",
      summary: "Merge <INSERT_PR_TITLE>",
    }),
  }), env, ctx);
  assert.equal(rZp.status, 422);
  assert.equal((await rZp.json()).gate, "ZP-01");

  // Bad sha256_12 -> 400
  const rBad = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { ...authH, "content-type": "application/json" },
    body: JSON.stringify({
      repo: "Alphav00/horus",
      pr_number: 10,
      sha256_12: "bad",
      requester_seat: "builder",
      summary: "Bad hash",
    }),
  }), env, ctx);
  assert.equal(rBad.status, 400);
}

// 2. Full end-to-end handshake: create -> HexCore poll /pending -> Ed25519 signed APPROVED -> agent poll
{
  const env = mkEnv();
  const { privateKey, pubRaw } = makeDeviceKey();
  env.kv.set("agent:chi-pixel10", pubRaw);

  const createBody = JSON.stringify({
    repo: "Alphav00/lattice-edge",
    pr_number: 271,
    sha256_12: "fedcba987654",
    requester_seat: "gemini",
    summary: "Wire HorusApprovalClient into HexCore overlay and notifications",
    ttl_sec: 900,
  });

  const rCreate = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { ...authH, "content-type": "application/json", "idempotency-key": "hsk-retry-001" },
    body: createBody,
  }), env, ctx);
  assert.equal(rCreate.status, 201);
  const created = await rCreate.json();
  assert.match(created.id, /^hsk_[0-9a-f]{12}$/);
  assert.equal(created.state, "PENDING");
  assert.equal(created.repo, "Alphav00/lattice-edge");
  assert.equal(created.pr_number, 271);

  // Retry deduplication
  const rDup = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { ...authH, "content-type": "application/json", "idempotency-key": "hsk-retry-001" },
    body: createBody,
  }), env, ctx);
  assert.equal(rDup.status, 201);
  assert.equal(rDup.headers.get("x-horus-deduplicated"), "true");

  // Unauthenticated /pending -> 403
  const rPendUnauth = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals/pending"), env, ctx);
  assert.equal(rPendUnauth.status, 403);

  // HexCore polls /v1/approvals/pending with Ed25519 device signature
  const now = Math.floor(Date.now() / 1000);
  const pendHeaders = signHeaders("chi-pixel10", privateKey, "GET", "/v1/approvals/pending", "", now);
  const rPend = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals/pending", {
    method: "GET",
    headers: pendHeaders,
  }), env, ctx);
  assert.equal(rPend.status, 200);
  const pendJson = await rPend.json();
  assert.equal(pendJson.count, 1);
  assert.equal(pendJson.pending[0].id, created.id);

  // Tampered signature on /decide -> 401 bad_signature
  const decidePath = `/v1/approvals/${created.id}/decide`;
  const decideBody = JSON.stringify({ decision: "APPROVED", note: "Ship it" });
  const badDecideHeaders = signHeaders("chi-pixel10", privateKey, "POST", decidePath, JSON.stringify({ decision: "DENIED" }), now);
  const rBadSig = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...badDecideHeaders, "content-type": "application/json" },
    body: decideBody,
  }), env, ctx);
  assert.equal(rBadSig.status, 401);
  assert.equal((await rBadSig.json()).error, "bad_signature");

  // Valid Ed25519 signed APPROVED decision
  const decideHeaders = signHeaders("chi-pixel10", privateKey, "POST", decidePath, decideBody, now);
  const rDecide = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...decideHeaders, "content-type": "application/json" },
    body: decideBody,
  }), env, ctx);
  assert.equal(rDecide.status, 200);
  assert.match(rDecide.headers.get("x-horus-audit-receipt"), /^rcpt_[0-9a-f]{12}$/);
  const decided = await rDecide.json();
  assert.equal(decided.state, "APPROVED");
  assert.equal(decided.decision.decision, "APPROVED");
  assert.equal(decided.decision.device_id, "chi-pixel10");
  assert.equal(decided.decision.note, "Ship it");
  assert.match(decided.decision.sig, /^[A-Za-z0-9_-]{86}$/);

  // Double-decide -> 409 already_decided
  const rDouble = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...decideHeaders, "content-type": "application/json" },
    body: decideBody,
  }), env, ctx);
  assert.equal(rDouble.status, 409);

  // /pending is now empty
  const rPendAfter = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals/pending", {
    method: "GET",
    headers: pendHeaders,
  }), env, ctx);
  assert.equal(rPendAfter.status, 200);
  assert.equal((await rPendAfter.json()).count, 0);

  // Agent polls GET /v1/approvals/<id>
  const rGet = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals/" + created.id, {
    method: "GET",
    headers: authH,
  }), env, ctx);
  assert.equal(rGet.status, 200);
  const finalRec = await rGet.json();
  assert.equal(finalRec.state, "APPROVED");
  assert.equal(finalRec.decision.auth_mode, "ed25519");
  // Validate runtime Worker record directly against contracts/approval-handshake.schema.json
  const tmpFile = "/tmp/hsk-runtime-check.json";
  writeFileSync(tmpFile, JSON.stringify(finalRec));
  try {
    execFileSync("python3", ["contracts/check_handshake.py", tmpFile], { stdio: "pipe" });
  } finally {
    unlinkSync(tmpFile);
  }
  // Wrong HTTP method -> 405
  const r405 = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals/pending", { method: "DELETE" }), env, ctx);
  assert.equal(r405.status, 405);
}

// 3. TTL expiry transition (PENDING -> EXPIRED on GET, 410 on /decide)
{
  const env = mkEnv();
  const t0 = 1800000000;
  const tokenOk = async (req, e) => req.headers.get("authorization") === "Bearer " + e.HORUS_PUBLISH_TOKEN;
  const rCreate = await handleHandshake(
    new Request("https://horus.pathofphi.com/v1/approvals/handshake", {
      method: "POST",
      headers: { ...authH, "content-type": "application/json" },
      body: JSON.stringify({
        repo: "Alphav00/horus",
        pr_number: 11,
        sha256_12: "abcdef012345",
        requester_seat: "thor",
        summary: "Short TTL test",
        ttl_sec: 60,
      }),
    }),
    env,
    t0,
    tokenOk
  );
  assert.equal(rCreate.status, 201);
  const rec = await rCreate.json();

  const rExpGet = await handleHandshake(
    new Request("https://horus.pathofphi.com/v1/approvals/" + rec.id, { method: "GET", headers: authH }),
    env,
    t0 + 61,
    tokenOk
  );
  assert.equal(rExpGet.status, 200);
  assert.equal((await rExpGet.json()).state, "EXPIRED");

  const rExpDecide = await handleHandshake(
    new Request("https://horus.pathofphi.com/v1/approvals/" + rec.id + "/decide", {
      method: "POST",
      headers: { ...authH, "content-type": "application/json" },
      body: JSON.stringify({ decision: "DENIED" }),
    }),
    env,
    t0 + 61,
    tokenOk
  );
  assert.equal(rExpDecide.status, 410);
}

// 4. Seat separation enforcement (auditor_seat !== requester_seat -> 403 seat_separation_violation)
{
  const env = mkEnv();
  const { privateKey, pubRaw } = makeDeviceKey();
  env.kv.set("agent:builder", pubRaw);

  const rCreate = await worker.fetch(new Request("https://horus.pathofphi.com/v1/approvals", {
    method: "POST",
    headers: { ...authH, "content-type": "application/json" },
    body: JSON.stringify({
      repo: "Alphav00/horus",
      pr_number: 27,
      sha256_12: "abcdef012345",
      requester_seat: "builder",
      summary: "Verify seat separation on /decide",
      ttl_sec: 900,
    }),
  }), env, ctx);
  assert.equal(rCreate.status, 201);
  const created = await rCreate.json();

  const decidePath = `/v1/approvals/${created.id}/decide`;
  const now = Math.floor(Date.now() / 1000);

  // Same seat via body.auditor_seat -> 403 seat_separation_violation
  const sameSeatBody = JSON.stringify({ decision: "APPROVED", auditor_seat: "builder" });
  const rSameBody = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...authH, "content-type": "application/json" },
    body: sameSeatBody,
  }), env, ctx);
  assert.equal(rSameBody.status, 403);
  assert.equal((await rSameBody.json()).error, "seat_separation_violation");

  // Same seat via Ed25519 x-horus-agent === requester_seat -> 403 seat_separation_violation
  const devBody = JSON.stringify({ decision: "APPROVED", auditor_seat: "auditor" });
  const devHeaders = signHeaders("builder", privateKey, "POST", decidePath, devBody, now);
  const rSameAgent = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...devHeaders, "content-type": "application/json" },
    body: devBody,
  }), env, ctx);
  assert.equal(rSameAgent.status, 403);
  assert.equal((await rSameAgent.json()).error, "seat_separation_violation");

  // Distinct auditor_seat !== requester_seat -> 200 APPROVED
  const okBody = JSON.stringify({ decision: "APPROVED", auditor_seat: "thor-auditor", note: "Independent audit pass" });
  const rOk = await worker.fetch(new Request("https://horus.pathofphi.com" + decidePath, {
    method: "POST",
    headers: { ...authH, "content-type": "application/json" },
    body: okBody,
  }), env, ctx);
  assert.equal(rOk.status, 200);
  const decided = await rOk.json();
  assert.equal(decided.state, "APPROVED");
}

console.log("APPROVAL_HANDSHAKE_ALL_PASS");
