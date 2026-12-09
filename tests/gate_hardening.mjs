import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from '../worker/src/worker.js';
import { handleConverge } from '../worker/src/converge.js';

if (!globalThis.crypto.subtle.timingSafeEqual) { globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)); }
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
        if (o && o.type === 'arrayBuffer') {
          return typeof v === 'string' ? new TextEncoder().encode(v).buffer : v;
        }
        return typeof v === 'string' ? v : new TextDecoder().decode(v);
      },
      put: async (k, v, opts) => {
        putCalls.push({ k, opts });
        kv.set(k, v);
      },
    },
    PREFIX_SALT: 'test-salt-123',
    HORUS_PUBLISH_TOKEN: 'test-publish-token',
    CONVERGE_KEY: Buffer.from('0123456789abcdef0123456789abcdef').toString('base64url'),
  };
}

const ctx = { waitUntil() {} };
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const authH = { authorization: 'Bearer test-publish-token' };

// 1. Zero-placeholder gate (ZP-01) on /v1/manifests and /v1/artifacts
{
  const env = mkEnv();
  const badManifest = JSON.stringify({ name: 'test', token: '<INSERT_TOKEN>' });
  const h = sha256(badManifest);
  const r = await worker.fetch(new Request('https://horus.pathofphi.com/v1/manifests/' + h, {
    method: 'PUT', headers: { ...authH, 'content-length': String(badManifest.length) }, body: badManifest,
  }), env, ctx);
  assert.equal(r.status, 422);
  const j = await r.json();
  assert.equal(j.error, 'placeholder_detected');
  assert.equal(j.gate, 'ZP-01');
}

// 1b. Uploads enforce only upload_rules (ZP-01, ZP-05; Chi 2026-12-09). A leading BOM is not dropped.
{
  const env = mkEnv();
  const body = '\ufeff{"name":"bom"}';
  const r = await worker.fetch(new Request('https://horus.pathofphi.com/v1/manifests/' + sha256(body), { method: 'PUT', headers: authH, body }), env, ctx);
  assert.equal(r.status, 422);
  const j = await r.json();
  assert.equal(j.error, 'placeholder_detected');
  assert.equal(j.gate, 'ZP-05');
  assert.equal(env.kv.size, 0);
}
for (const [body, ext] of [['def run():\n    ...\n', '.py'], ['Fish &amp; chips\n', '.md'], ['<tbody><tr><td>1</td></tr></tbody>\n', '.md']]) {
  const env = mkEnv();
  const r = await worker.fetch(new Request('https://horus.pathofphi.com/v1/artifacts/' + sha256(body) + ext, {
    method: 'PUT', headers: { ...authH, 'x-horus-preapproved': 'true', 'x-horus-non-interactive': 'true' }, body,
  }), env, ctx);
  assert.equal(r.status, 201, 'ZP-02..04/06 do not block uploads: ' + ext);
}

// 2. Pre-approved bypass + audit receipt + session grant cache + retry dedup on CAS PUT
{
  const env = mkEnv();
  const goodManifest = JSON.stringify({ name: 'clean-skill', version: '1.0.0' });
  const h = sha256(goodManifest);
  const r1 = await worker.fetch(new Request('https://horus.pathofphi.com/v1/manifests/' + h, {
    method: 'PUT',
    headers: {
      ...authH,
      'x-horus-preapproved': 'true',
      'x-horus-non-interactive': 'true',
      'x-horus-session': 'sess_abc12345',
      'idempotency-key': 'retry-key-001',
    },
    body: goodManifest,
  }), env, ctx);
  assert.equal(r1.status, 201);
  const rcpt = r1.headers.get('x-horus-audit-receipt');
  assert.match(rcpt, /^rcpt_[0-9a-f]{12}$/);
  const auditKeys = [...env.kv.keys()].filter((k) => k.startsWith('audit:'));
  assert.equal(auditKeys.length, 1);
  assert.equal(JSON.parse(env.kv.get(auditKeys[0])).schema_version, 1);
  assert.equal(JSON.parse(env.kv.get(auditKeys[0])).preapproved, true);

  // Retry with same idempotency-key -> deduplicated
  const putsBefore = env.putCalls.length;
  const r2 = await worker.fetch(new Request('https://horus.pathofphi.com/v1/manifests/' + h, {
    method: 'PUT',
    headers: { ...authH, 'idempotency-key': 'retry-key-001' },
    body: goodManifest,
  }), env, ctx);
  assert.equal(r2.status, 201);
  assert.equal(r2.headers.get('x-horus-deduplicated'), 'true');
  assert.equal(env.putCalls.length, putsBefore);

  // Subsequent upload in same session hits session grant cache
  const m2 = JSON.stringify({ name: 'clean-skill-2', version: '1.0.1' });
  const h2 = sha256(m2);
  const r3 = await worker.fetch(new Request('https://horus.pathofphi.com/v1/manifests/' + h2, {
    method: 'PUT',
    headers: { ...authH, 'x-horus-session': 'sess_abc12345' },
    body: m2,
  }), env, ctx);
  assert.equal(r3.status, 201);
  assert.equal(r3.headers.get('x-horus-grant-cache'), 'hit');
}

// 3. Decoupled async approval wait state (/v1/approvals & Prefer: respond-async)
{
  const env = mkEnv();
  const r1 = await worker.fetch(new Request('https://horus.pathofphi.com/v1/approvals', {
    method: 'POST',
    headers: { ...authH, 'content-type': 'application/json', 'x-horus-session': 'sess_async99' },
    body: JSON.stringify({ action: 'deploy:worker', target: 'horus-prod' }),
  }), env, ctx);
  assert.equal(r1.status, 202);
  const j1 = await r1.json();
  assert.equal(j1.status, 'pending');
  assert.equal(j1.queue_state, 'queued');
  assert.match(j1.approval_id, /^apr_[0-9a-f]{12}$/);

  // Poll pending status
  const rPoll = await worker.fetch(new Request('https://horus.pathofphi.com' + j1.poll_url, {
    method: 'GET', headers: authH,
  }), env, ctx);
  assert.equal(rPoll.status, 200);
  assert.equal((await rPoll.json()).status, 'pending');

  // Resolve approval -> populates session grant cache
  const rRes = await worker.fetch(new Request('https://horus.pathofphi.com' + j1.poll_url + '/resolve', {
    method: 'POST',
    headers: { ...authH, 'content-type': 'application/json' },
    body: JSON.stringify({ decision: 'approved', actor: 'chi' }),
  }), env, ctx);
  assert.equal(rRes.status, 200);
  assert.equal((await rRes.json()).status, 'approved');

  // Next request in same session hits grant cache immediately
  const rNext = await worker.fetch(new Request('https://horus.pathofphi.com/v1/approvals', {
    method: 'POST',
    headers: { ...authH, 'content-type': 'application/json', 'x-horus-session': 'sess_async99' },
    body: JSON.stringify({ action: 'deploy:worker', target: 'horus-prod' }),
  }), env, ctx);
  assert.equal(rNext.status, 200);
  const jNext = await rNext.json();
  assert.equal(jNext.status, 'approved');
  assert.equal(jNext.cached, true);
}

// 4. Converge mint: async queued when FR + preapproved audit receipt
{
  const env = mkEnv();
  const now = 1800000000;
  env.kv.set('alias', JSON.stringify({ gate: { seq: 10, exp: now + 600 }, character: { light: 'FR' } }));
  const rAsync = await handleConverge(new Request('https://horus.pathofphi.com/converge/mint?g=chi&async=1'), env, now, async () => true);
  assert.equal(rAsync.status, 202);
  assert.equal((await rAsync.json()).queue_state, 'queued');

  env.kv.set('alias', JSON.stringify({ gate: { seq: 11, exp: now + 600 }, character: { light: 'GpFl3W' } }));
  const rMint = await handleConverge(new Request('https://horus.pathofphi.com/converge/mint?g=chi', {
    headers: { 'x-horus-preapproved': 'true', 'x-horus-non-interactive': 'true', 'idempotency-key': 'mint-retry-1' },
  }), env, now, async () => true);
  assert.equal(rMint.status, 200);
  const jm = await rMint.json();
  assert.match(jm.audit_receipt.receipt_id, /^rcpt_[0-9a-f]{12}$/);
}

console.log('GATE_HARDENING_ALL_PASS');