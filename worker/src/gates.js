// Horus Gate Hardening: pre-approved bypass + audit receipts, decoupled async approval wait state,
// session-scoped grant cache, retry deduplication, and zero-placeholder / KV persistence alignment.

const SAFE_HEADERS = {
  "content-security-policy": "sandbox; default-src 'none'",
  "x-content-type-options": "nosniff",
  "access-control-allow-origin": "*",
  "cache-control": "no-store",
};

export const APPROVAL_TTL_S = 900;
export const GRANT_TTL_S = 900;
export const DEDUP_TTL_S = 600;
export const AUDIT_TTL_S = 604800;

const SESSION_RE = /^[A-Za-z0-9_-]{8,64}$/;
const RETRY_RE = /^[A-Za-z0-9_.:-]{8,128}$/;
const ACTION_RE = /^[A-Za-z0-9_.:/-]{1,64}$/;

const PLACEHOLDER_PATTERNS = [
  /\{[A-Z][A-Z0-9_]*[:}]/,
  /<(?:INSERT|TODO|TBD|PLACEHOLDER)[A-Z0-9_-]*>/,
  /\[(?:INSERT|TODO|TBD|PLACEHOLDER)[A-Z0-9 _-]*\]/,
  /\b(?:TBD|FIXME|PLACEHOLDER_TOKEN)\b/,
];

export function findPlaceholder(text) {
  if (typeof text !== "string" || !text.length) return { ok: true };
  for (const re of PLACEHOLDER_PATTERNS) {
    const m = text.match(re);
    if (m) return { ok: false, gate: "ZP-01", match: m[0] };
  }
  return { ok: true };
}

export async function sha256_12(input) {
  const buf = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 12);
}

export async function kvGetJson(env, key) {
  if (!env?.HORUS?.get) return null;
  try {
    const raw = await env.HORUS.get(key);
    if (!raw || typeof raw !== "string") return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function kvPutSafe(env, key, obj, expirationTtl) {
  if (!env?.HORUS?.put) return false;
  try {
    const opts = expirationTtl ? { expirationTtl } : undefined;
    await env.HORUS.put(key, JSON.stringify(obj), opts);
    return true;
  } catch {
    return false;
  }
}

export function getSessionId(req) {
  const v = (req.headers.get("x-horus-session") || "").trim();
  return SESSION_RE.test(v) ? v : null;
}

export function getRetryKey(req) {
  const v = (req.headers.get("idempotency-key") || req.headers.get("x-horus-retry-key") || "").trim();
  return RETRY_RE.test(v) ? v : null;
}

export function checkPreapproved(req) {
  const p = (req.headers.get("x-horus-preapproved") || "").trim().toLowerCase();
  const ni = (req.headers.get("x-horus-non-interactive") || "").trim().toLowerCase();
  const preapproved = p === "true" || p === "1";
  const nonInteractive = ni === "true" || ni === "1";
  return {
    preapproved,
    nonInteractive,
    nonInteractiveBlocked: nonInteractive && !preapproved,
  };
}

export function wantsAsync(req) {
  const prefer = (req.headers.get("prefer") || "").toLowerCase();
  const xAsync = (req.headers.get("x-horus-async") || "").trim().toLowerCase();
  return prefer.includes("respond-async") || xAsync === "true" || xAsync === "1";
}

export async function recordAuditReceipt(env, { action, target, actor = "token", preapproved = false, nonInteractive = false, sessionId = null, now = Math.floor(Date.now() / 1000) }) {
  const payload = `${action}|${target}|${actor}|${preapproved}|${nonInteractive}|${sessionId || ""}|${now}`;
  const digest12 = await sha256_12(payload);
  const receipt_id = `rcpt_${digest12}`;
  const receipt = {
    schema_version: 1,
    receipt_id,
    action,
    target,
    actor,
    preapproved,
    non_interactive: nonInteractive,
    session_id: sessionId,
    ts: now,
    sha256_12: digest12,
  };
  await kvPutSafe(env, `audit:${now}:${receipt_id}`, receipt, AUDIT_TTL_S);
  return receipt;
}

export async function checkDedup(env, scope, retryKey) {
  if (!retryKey) return null;
  return await kvGetJson(env, `dedup:${scope}:${retryKey}`);
}

export async function storeDedup(env, scope, retryKey, status, body, receiptId = null, now = Math.floor(Date.now() / 1000)) {
  if (!retryKey) return false;
  return await kvPutSafe(env, `dedup:${scope}:${retryKey}`, {
    schema_version: 1,
    status,
    body,
    receipt_id: receiptId,
    updated_at: now,
  }, DEDUP_TTL_S);
}

export async function checkSessionGrant(env, sessionId, scope, now = Math.floor(Date.now() / 1000)) {
  if (!sessionId) return null;
  const grant = await kvGetJson(env, `grant:${sessionId}:${scope}`);
  if (!grant || typeof grant.expires_at !== "number" || grant.expires_at <= now) return null;
  return grant;
}

export async function storeSessionGrant(env, sessionId, scope, receiptId, now = Math.floor(Date.now() / 1000)) {
  if (!sessionId) return false;
  return await kvPutSafe(env, `grant:${sessionId}:${scope}`, {
    schema_version: 1,
    session_id: sessionId,
    scope,
    receipt_id: receiptId,
    granted_at: now,
    expires_at: now + GRANT_TTL_S,
    updated_at: now,
  }, GRANT_TTL_S);
}

const jsonRes = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...SAFE_HEADERS, ...extra },
  });

export async function handleApprovals(req, env, now, tokenOkFn) {
  if (!(await tokenOkFn(req, env))) return jsonRes({ error: "forbidden" }, 403);
  const url = new URL(req.url);
  const p = url.pathname;

  if (p === "/v1/approvals" && req.method === "POST") {
    const retryKey = getRetryKey(req);
    const cached = await checkDedup(env, "approvals", retryKey);
    if (cached) {
      return jsonRes(cached.body, cached.status, {
        "x-horus-deduplicated": "true",
        ...(cached.receipt_id ? { "x-horus-audit-receipt": cached.receipt_id } : {}),
      });
    }

    let body;
    try {
      body = await req.json();
    } catch {
      return jsonRes({ error: "bad_json" }, 400);
    }
    const action = typeof body?.action === "string" ? body.action.trim() : "";
    const target = typeof body?.target === "string" ? body.target.trim() : "";
    if (!ACTION_RE.test(action) || !target || target.length > 256) {
      return jsonRes({ error: "bad_fields" }, 400);
    }
    const phAction = findPlaceholder(action);
    const phTarget = findPlaceholder(target);
    if (!phAction.ok || !phTarget.ok) {
      return jsonRes({ error: "placeholder_detected", gate: "ZP-01" }, 422);
    }

    const sessionId = getSessionId(req) || (typeof body?.session_id === "string" && SESSION_RE.test(body.session_id) ? body.session_id : null);
    const flags = checkPreapproved(req);
    const grant = await checkSessionGrant(env, sessionId, action, now);

    if (flags.preapproved || grant) {
      const receipt = await recordAuditReceipt(env, {
        action,
        target,
        actor: grant ? "session_grant" : "preapproved_bypass",
        preapproved: flags.preapproved,
        nonInteractive: flags.nonInteractive,
        sessionId,
        now,
      });
      if (sessionId && !grant) {
        await storeSessionGrant(env, sessionId, action, receipt.receipt_id, now);
      }
      const resBody = {
        status: "approved",
        cached: Boolean(grant),
        preapproved: flags.preapproved,
        receipt,
      };
      await storeDedup(env, "approvals", retryKey, 200, resBody, receipt.receipt_id, now);
      return jsonRes(resBody, 200, {
        "x-horus-audit-receipt": receipt.receipt_id,
        ...(grant ? { "x-horus-grant-cache": "hit" } : {}),
      });
    }

    const approvalId = `apr_${await sha256_12(`${action}|${target}|${sessionId || ""}|${now}`)}`;
    const record = {
      schema_version: 1,
      approval_id: approvalId,
      status: "pending",
      queue_state: "queued",
      action,
      target,
      session_id: sessionId,
      non_interactive: flags.nonInteractive,
      created_at: now,
      expires_at: now + APPROVAL_TTL_S,
      updated_at: now,
    };
    await kvPutSafe(env, `approval:${approvalId}`, record, APPROVAL_TTL_S);
    const resBody = {
      status: "pending",
      queue_state: "queued",
      approval_id: approvalId,
      poll_url: `/v1/approvals/${approvalId}`,
      retry_after_s: 5,
      expires_at: record.expires_at,
    };
    await storeDedup(env, "approvals", retryKey, 202, resBody, null, now);
    return jsonRes(resBody, 202, { "retry-after": "5" });
  }

  const mGet = p.match(/^\/v1\/approvals\/(apr_[0-9a-f]{12,24})$/);
  if (mGet && req.method === "GET") {
    const rec = await kvGetJson(env, `approval:${mGet[1]}`);
    if (!rec) return jsonRes({ error: "not_found" }, 404);
    if (rec.status === "pending" && rec.expires_at <= now) {
      rec.status = "expired";
      rec.queue_state = "expired";
      rec.updated_at = now;
    }
    return jsonRes(rec, 200);
  }

  const mRes = p.match(/^\/v1\/approvals\/(apr_[0-9a-f]{12,24})\/resolve$/);
  if (mRes && req.method === "POST") {
    const rec = await kvGetJson(env, `approval:${mRes[1]}`);
    if (!rec) return jsonRes({ error: "not_found" }, 404);
    if (rec.expires_at <= now) return jsonRes({ error: "expired" }, 410);
    let body;
    try {
      body = await req.json();
    } catch {
      return jsonRes({ error: "bad_json" }, 400);
    }
    const decision = body?.decision;
    if (decision !== "approved" && decision !== "denied") {
      return jsonRes({ error: "bad_decision" }, 400);
    }
    const actor = typeof body?.actor === "string" && /^[A-Za-z0-9_-]{1,32}$/.test(body.actor) ? body.actor : "operator";
    const receipt = await recordAuditReceipt(env, {
      action: rec.action,
      target: rec.target,
      actor,
      preapproved: false,
      nonInteractive: Boolean(rec.non_interactive),
      sessionId: rec.session_id || null,
      now,
    });
    rec.status = decision;
    rec.queue_state = decision;
    rec.resolved_by = actor;
    rec.receipt_id = receipt.receipt_id;
    rec.updated_at = now;
    await kvPutSafe(env, `approval:${mRes[1]}`, rec, APPROVAL_TTL_S);
    if (decision === "approved" && rec.session_id) {
      await storeSessionGrant(env, rec.session_id, rec.action, receipt.receipt_id, now);
    }
    return jsonRes({ status: decision, approval_id: rec.approval_id, receipt }, 200, {
      "x-horus-audit-receipt": receipt.receipt_id,
    });
  }

  return jsonRes({ error: "method_not_allowed" }, 405, { allow: "GET, POST" });
}
