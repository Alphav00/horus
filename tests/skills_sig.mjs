import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from '../worker/src/worker.js';

globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

function mkEnv() {
  const kv = new Map();
  return {
    kv,
    HORUS: {
      get: async (k) => kv.get(k) ?? null,
      put: async (k, v) => kv.set(k, v),
    },
    PREFIX_SALT: 'test-salt-123',
    HORUS_PUBLISH_TOKEN: 'test-publish-token',
    CONVERGE_KEY: Buffer.from('0123456789abcdef0123456789abcdef').toString('base64url'),
  };
}

const ctx = { waitUntil() {} };
const get = (env, path) =>
  worker.fetch(new Request('https://horus.pathofphi.com' + path), env, ctx);

// 1. No signature in KV: the route says the index is unsigned and is never cached.
{
  const env = mkEnv();
  const r = await get(env, '/skills.json.sig');
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error, 'skills_index_unsigned');
  assert.equal(r.headers.get('cache-control'), 'no-store');
}

// 2. A signature over the exact /skills.json bytes is served and verifies.
{
  const env = mkEnv();
  const index = await get(env, '/skills.json');
  assert.equal(index.status, 200);
  const body = await index.text();
  assert.equal(JSON.parse(body).signed, true);
  assert.match(JSON.parse(body).note, /\/skills\.json\.sig/);

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const sig = crypto.sign(null, Buffer.from(body), privateKey);
  const b64u = sig.toString('base64url');
  env.kv.set('skills:sig', b64u);

  const r = await get(env, '/skills.json.sig');
  assert.equal(r.status, 200);
  assert.equal(await r.text(), b64u);
  assert.equal(r.headers.get('content-type'), 'text/plain; charset=utf-8');
  assert.equal(r.headers.get('cache-control'), 'public, max-age=300');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('access-control-allow-origin'), '*');

  const jwk = publicKey.export({ format: 'jwk' });
  const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  assert.ok(crypto.verify(null, Buffer.from(body), key, sig), 'signature must verify over the served index');
  assert.ok(!crypto.verify(null, Buffer.from(body + ' '), key, sig), 'one extra byte must fail');
}

console.log('SKILLS_SIG_ALL_PASS');
