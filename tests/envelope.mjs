// Signed gate envelope (POST /v1/gate/evaluate). Uses a throwaway Ed25519 key, never g1.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import worker from "../worker/src/worker.js";
import { handleGateEvaluate, canonical, G1_PUBKEY_B64U, MACRO_SLOTS } from "../worker/src/envelope.js";

if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

const TOKEN = "test-publish-token";
const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const PEM_B64 = Buffer.from(privateKey.export({ type: "pkcs8", format: "pem" })).toString("base64");
const PUB = publicKey.export({ format: "jwk" }).x;
const env = { HORUS_PUBLISH_TOKEN: TOKEN, HORUS_GATE_ED25519_PEM_B64: PEM_B64, HORUS: { get: async () => null, put: async () => {} } };
const tokenOk = async (req, e) => req.headers.get("authorization") === "Bearer " + e.HORUS_PUBLISH_TOKEN;
const NOW = Date.UTC(2026, 11, 9, 21, 0, 0, 123);
const post = (body, auth = true) => new Request("https://horus.pathofphi.com/v1/gate/evaluate", {
  method: "POST", body, headers: auth ? { authorization: "Bearer " + TOKEN } : {},
});
const sigOk = (env_) => {
  const { horus_signature: s, ...rest } = env_;
  return crypto.verify(null, Buffer.from(canonical(rest), "utf8"), publicKey, Buffer.from(s.signature_b64u, "base64url"));
};
let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log("ok", name); };

// Canonical bytes match Python json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False).
await t("canonical matches python", async () => {
  const c = canonical({ b: [1, { z: "é \u{1F600}", a: null }], a: true });
  assert.equal(crypto.createHash("sha256").update(c, "utf8").digest("hex"),
    "6de2c2ed40971594015a518ec89d4dd20ccae37568366824d7be1b30a5e71989");
});

await t("clean text, pinned key -> PASS, signature verifies", async () => {
  const r = await handleGateEvaluate(post('{"a":1}'), env, NOW, tokenOk, PUB);
  assert.equal(r.status, 200);
  const e = await r.json();
  assert.equal(e.verdict, "PASS");
  assert.equal(e.horus_signature.verified, true);
  assert.equal(e.horus_signature.key_id, "g1");
  assert.equal(e.horus_signature.pinned_pubkey_b64u, G1_PUBKEY_B64U);
  assert.match(e.horus_signature.signature_b64u, /^[A-Za-z0-9_-]{86}$/);
  assert.equal(e.evaluated_at_utc, "2026-12-09T21:00:00Z");
  assert.deepEqual(e.macro_slots, MACRO_SLOTS);
  assert.equal(e.macro_slots[7].layer, "analytic_wave");
  assert.equal(e.macro_slots[7].rank, 1);
  assert.ok(sigOk(e));
});

await t("placeholder -> FAIL_HARD_STOP, still signed", async () => {
  const e = await (await handleGateEvaluate(post("hello {{name}}"), env, NOW, tokenOk, PUB)).json();
  assert.equal(e.verdict, "FAIL_HARD_STOP");
  assert.equal(e.zp_checks["ZP-01"].passed, false);
  assert.equal(e.zp_checks["ZP-01"].first, "{{name}}");
  assert.ok(sigOk(e));
});

await t("leading BOM is kept and counted", async () => {
  const e = await (await handleGateEvaluate(post("﻿{}"), env, NOW, tokenOk, PUB)).json();
  assert.equal(e.zp_checks["ZP-05"].violation_count, 1);
  assert.equal(e.zp_checks.utf8_bom_count, 1);
  assert.equal(e.verdict, "FAIL_HARD_STOP");
});

await t("key that is not g1 -> RB-SIG, verified false", async () => {
  const e = await (await handleGateEvaluate(post("ok"), env, NOW, tokenOk)).json();
  assert.equal(e.verdict, "RB-SIG");
  assert.equal(e.horus_signature.verified, false);
  assert.ok(sigOk(e)); // signed by the throwaway key, which the pinned g1 key would reject
});

await t("tampering breaks the signature", async () => {
  const e = await (await handleGateEvaluate(post("ok"), env, NOW, tokenOk, PUB)).json();
  e.verdict = "FAIL_HARD_STOP";
  assert.equal(sigOk(e), false);
});

await t("guards: token, method, secret, utf-8, size", async () => {
  assert.equal((await handleGateEvaluate(post("x", false), env, NOW, tokenOk)).status, 403);
  assert.equal((await handleGateEvaluate(new Request("https://h/v1/gate/evaluate"), env, NOW, tokenOk)).status, 405);
  assert.equal((await handleGateEvaluate(post("x"), { ...env, HORUS_GATE_ED25519_PEM_B64: undefined }, NOW, tokenOk)).status, 503);
  assert.equal((await handleGateEvaluate(post("x"), { ...env, HORUS_GATE_ED25519_PEM_B64: "bm90IGEga2V5" }, NOW, tokenOk)).status, 503);
  assert.equal((await handleGateEvaluate(post(new Uint8Array([0xff, 0xfe, 0x41])), env, NOW, tokenOk)).status, 422);
  assert.equal((await handleGateEvaluate(post(""), env, NOW, tokenOk)).status, 413);
});

await t("wired into the Worker at /v1/gate/evaluate", async () => {
  const r = await worker.fetch(post('{"a":1}'), env, { waitUntil() {} });
  assert.equal(r.status, 200);
  const e = await r.json();
  assert.equal(e.gate_id, "GATE-ZP-MACRO");
  assert.equal(e.verdict, "RB-SIG"); // throwaway key is not g1
  assert.equal((await worker.fetch(post("x", false), env, { waitUntil() {} })).status, 403);
});

console.log(`envelope: ${n} checks passed`);
