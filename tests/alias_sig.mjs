import assert from "node:assert/strict";
import crypto from "node:crypto";
import worker from "../worker/src/worker.js";

if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), b);
}
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

const PATH = "/.well-known/horus.json.sig";
const SIG = "Cj2aoclAQnNue7y7j-F0IcsvTvHWS4IrAd4hymrZvgmiQqRj2ISig3RUosjLGBtMax7DCF6S87wpqXIFY-QuAA";

function mkEnv(kv) {
  return {
    HORUS: {
      get: async (k, o) => {
        const v = kv.get(k);
        if (v === undefined) return null;
        if (o && o.type === "arrayBuffer") {
          return typeof v === "string" ? new TextEncoder().encode(v).buffer : v;
        }
        return typeof v === "string" ? v : new TextDecoder().decode(v);
      },
      put: async (k, v) => { kv.set(k, v); },
    },
    PREFIX_SALT: "test-salt-123",
    HORUS_PUBLISH_TOKEN: "test-publish-token",
  };
}

const ctx = { waitUntil() {} };

async function fetchPath(env, method = "GET", path = PATH) {
  const res = await worker.fetch(new Request("https://horus.pathofphi.com" + path, { method }), env, ctx);
  const body = method === "HEAD" ? "" : await res.text();
  return { status: res.status, headers: res.headers, body };
}

function expectNoEpoch(r) {
  assert.equal(r.status, 404, "expected 404 no_epoch");
  assert.equal(r.headers.get("cache-control"), "no-store", "expected no-store");
  assert.deepEqual(JSON.parse(r.body), { error: "no_epoch" }, "expected no_epoch body");
}

// 1. Happy path: alias points at a seq, that seq's signature is served.
{
  const env = mkEnv(new Map([
    ["alias", JSON.stringify({ gate: { seq: 1504 } })],
    ["epoch:1504:sig", SIG],
    ["epoch:1503:sig", "stale-signature"],
  ]));
  const r = await fetchPath(env);
  assert.equal(r.status, 200, "expected 200");
  assert.equal(r.headers.get("content-type"), "text/plain; charset=utf-8", "expected text/plain");
  assert.equal(r.headers.get("cache-control"), "public, max-age=60", "expected max-age=60");
  assert.equal(r.body, SIG, "expected the signature of the alias' seq");
}

// 2. Alias present but the signature for that seq is gone -> 404, not a stale neighbour.
{
  const env = mkEnv(new Map([
    ["alias", JSON.stringify({ gate: { seq: 1504 } })],
    ["epoch:1503:sig", "stale-signature"],
  ]));
  expectNoEpoch(await fetchPath(env));
}

// 3. No alias at all.
{
  const env = mkEnv(new Map());
  expectNoEpoch(await fetchPath(env));
}

// 4. Alias is not JSON -> fail closed, no throw.
{
  const env = mkEnv(new Map([["alias", "not-json"]]));
  expectNoEpoch(await fetchPath(env));
}

// 5. Alias has no gate.seq -> fail closed, no throw.
{
  const env = mkEnv(new Map([["alias", JSON.stringify({ v: "h3", seq: 737 })]]));
  expectNoEpoch(await fetchPath(env));
}

// 6. gate.seq outside the [1-9][0-9]{0,5} range the immutable route accepts.
for (const seq of [0, -1, 1000000, 1.5, "1504", null]) {
  const env = mkEnv(new Map([
    ["alias", JSON.stringify({ gate: { seq } })],
    ["epoch:1504:sig", SIG],
  ]));
  expectNoEpoch(await fetchPath(env));
}

// 7. HEAD returns the same status and headers as GET, with no body.
{
  const env = mkEnv(new Map([
    ["alias", JSON.stringify({ gate: { seq: 1504 } })],
    ["epoch:1504:sig", SIG],
  ]));
  const g = await fetchPath(env, "GET");
  const h = await fetchPath(env, "HEAD");
  assert.equal(h.status, g.status, "HEAD status must match GET");
  assert.equal(h.headers.get("content-type"), g.headers.get("content-type"), "HEAD content-type must match GET");
  assert.equal(h.headers.get("cache-control"), g.headers.get("cache-control"), "HEAD cache-control must match GET");
  assert.equal(h.body, "", "HEAD must not return a body");
}

// 8. The alias signature is paired with the alias' own seq, not whichever seq is newest.
{
  const env = mkEnv(new Map([
    ["alias", JSON.stringify({ gate: { seq: 1500 } })],
    ["epoch:1500:sig", "sig-for-1500"],
    ["epoch:1504:sig", SIG],
  ]));
  const r = await fetchPath(env);
  assert.equal(r.status, 200, "expected 200");
  assert.equal(r.body, "sig-for-1500", "must serve the signature of the alias' seq");
}

console.log("ALIAS_SIG_ALL_PASS");
