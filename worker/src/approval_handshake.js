// Horus Approval Handshake Module:
// Bridges agent approval requests (e.g. pending PR merges) -> Horus Lighthouse KV -> HexCore device
// notification/overlay -> signed APPROVED / DENIED decision.
import {
  checkDedup,
  findPlaceholder,
  getRetryKey,
  kvGetJson,
  kvPutSafe,
  recordAuditReceipt,
  sha256_12,
  storeDedup,
} from "./gates.js";

const SAFE_HEADERS = {
  "content-security-policy": "sandbox; default-src 'none'",
  "x-content-type-options": "nosniff",
  "access-control-allow-origin": "*",
  "cache-control": "no-store",
};

export const HANDSHAKE_DEFAULT_TTL_S = 900;
export const HANDSHAKE_MIN_TTL_S = 60;
export const HANDSHAKE_MAX_TTL_S = 86400;
const TS_TOLERANCE_S = 300;
const MAX_DECIDE_BODY = 4096;
const MAX_PENDING_INDEX = 50;
const PENDING_INDEX_KEY = "hsk:pending";

const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const SHA256_12_RE = /^[0-9a-f]{12}$/;
const SEAT_RE = /^[A-Za-z0-9_-]{1,32}$/;
const AGENT_RE = /^[A-Za-z0-9_-]{1,32}$/;
const SIG_RE = /^[A-Za-z0-9_-]{86}$/;
const TS_RE = /^[0-9]{10}$/;
const HSK_ID_RE = /^hsk_[0-9a-f]{12,24}$/;

const jsonRes = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...SAFE_HEADERS, ...extra },
  });

const b64u = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

const hex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256hex(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

function hasDeviceHeaders(req) {
  return Boolean(
    req.headers.get("x-horus-agent") ||
    req.headers.get("x-horus-sig") ||
    req.headers.get("x-horus-ts")
  );
}

/**
 * Verifies Ed25519 device signature headers (`x-horus-agent`, `x-horus-ts`, `x-horus-sig`)
 * against KV `agent:<agent>` over `${ts}|${method}|${path}|${sha256hex(body)}`.
 */
export async function verifyDeviceSignature(req, env, method, path, bodyBytes, now) {
  const agent = (req.headers.get("x-horus-agent") || "").trim();
  const sig = (req.headers.get("x-horus-sig") || "").trim();
  const ts = (req.headers.get("x-horus-ts") || "").trim();
  if (!AGENT_RE.test(agent) || !SIG_RE.test(sig) || !TS_RE.test(ts)) {
    return { ok: false, status: 400, error: "bad_device_headers" };
  }
  const tsNum = Number(ts);
  if (Math.abs(now - tsNum) > TS_TOLERANCE_S) {
    return { ok: false, status: 401, error: "stale" };
  }
  const pub = env?.HORUS?.get ? await env.HORUS.get(`agent:${agent}`) : null;
  if (!pub) {
    return { ok: false, status: 401, error: "unknown_agent" };
  }
  const msg = new TextEncoder().encode(`${ts}|${method}|${path}|${await sha256hex(bodyBytes)}`);
  let valid = false;
  try {
    const key = await crypto.subtle.importKey("raw", b64u(pub), { name: "Ed25519" }, false, ["verify"]);
    valid = await crypto.subtle.verify("Ed25519", key, b64u(sig), msg);
  } catch {
    valid = false;
  }
  if (!valid) {
    return { ok: false, status: 401, error: "bad_signature" };
  }
  return { ok: true, agent, ts: tsNum, sig };
}

async function authenticateReaderOrDecider(req, env, method, path, bodyBytes, now, tokenOkFn) {
  if (hasDeviceHeaders(req)) {
    const dev = await verifyDeviceSignature(req, env, method, path, bodyBytes, now);
    if (!dev.ok) return dev;
    return { ok: true, mode: "ed25519", agent: dev.agent, ts: dev.ts, sig: dev.sig };
  }
  if (await tokenOkFn(req, env)) {
    return { ok: true, mode: "bearer_token", agent: "horus-token", ts: now, sig: null };
  }
  return { ok: false, status: 403, error: "forbidden" };
}

async function updatePendingIndex(env, now, addEntry = null, removeId = null) {
  const existing = (await kvGetJson(env, PENDING_INDEX_KEY)) || [];
  const list = Array.isArray(existing) ? existing : [];
  const filtered = list.filter(
    (item) =>
      item &&
      typeof item.id === "string" &&
      HSK_ID_RE.test(item.id) &&
      typeof item.expires_at === "number" &&
      item.expires_at > now &&
      item.id !== removeId &&
      (!addEntry || item.id !== addEntry.id)
  );
  if (addEntry) filtered.unshift(addEntry);
  await kvPutSafe(env, PENDING_INDEX_KEY, filtered.slice(0, MAX_PENDING_INDEX), HANDSHAKE_MAX_TTL_S);
}

export function isHandshakePayload(body) {
  return Boolean(
    body &&
    typeof body === "object" &&
    (body.repo !== undefined ||
      body.pr_number !== undefined ||
      body.sha256_12 !== undefined ||
      body.requester_seat !== undefined)
  );
}

export async function handleHandshake(req, env, now, tokenOkFn, preParsedBody = null) {
  const url = new URL(req.url);
  const p = url.pathname;

  // 1. Create a new approval handshake request (agents -> Horus Lighthouse)
  if ((p === "/v1/approvals" || p === "/v1/approvals/handshake") && req.method === "POST") {
    if (!(await tokenOkFn(req, env))) return jsonRes({ error: "forbidden" }, 403);

    const retryKey = getRetryKey(req);
    const cached = await checkDedup(env, "hsk_create", retryKey);
    if (cached) {
      return jsonRes(cached.body, cached.status, { "x-horus-deduplicated": "true" });
    }

    let body = preParsedBody;
    if (!body) {
      try {
        body = await req.json();
      } catch {
        return jsonRes({ error: "bad_json" }, 400);
      }
    }

    const repo = typeof body?.repo === "string" ? body.repo.trim() : "";
    const prNumber = body?.pr_number;
    const sha12 = typeof body?.sha256_12 === "string" ? body.sha256_12.trim() : "";
    const seat = typeof body?.requester_seat === "string" ? body.requester_seat.trim() : "";
    const summary = typeof body?.summary === "string" ? body.summary.trim() : "";
    const ttlRaw = body?.ttl_sec === undefined ? HANDSHAKE_DEFAULT_TTL_S : body.ttl_sec;

    if (
      !REPO_RE.test(repo) ||
      repo.length > 128 ||
      !Number.isInteger(prNumber) ||
      prNumber < 1 ||
      prNumber > 9999999 ||
      !SHA256_12_RE.test(sha12) ||
      !SEAT_RE.test(seat) ||
      !summary ||
      summary.length > 512 ||
      !Number.isInteger(ttlRaw) ||
      ttlRaw < HANDSHAKE_MIN_TTL_S ||
      ttlRaw > HANDSHAKE_MAX_TTL_S
    ) {
      return jsonRes({ error: "bad_fields" }, 400);
    }

    for (const field of [repo, seat, summary]) {
      const ph = findPlaceholder(field);
      if (!ph.ok) {
        return jsonRes({ error: "placeholder_detected", gate: ph.gate }, 422);
      }
    }

    const id = `hsk_${await sha256_12(`${repo}|${prNumber}|${sha12}|${seat}|${now}`)}`;
    const record = {
      schema_version: 1,
      id,
      repo,
      pr_number: prNumber,
      sha256_12: sha12,
      requester_seat: seat,
      summary,
      ttl_sec: ttlRaw,
      state: "PENDING",
      created_at: now,
      expires_at: now + ttlRaw,
      updated_at: now,
    };

    const stored = await kvPutSafe(env, `hsk:${id}`, record, ttlRaw);
    if (!stored) return jsonRes({ error: "storage_busy" }, 503);
    await updatePendingIndex(env, now, { id, expires_at: record.expires_at });

    const resBody = {
      ...record,
      poll_url: `/v1/approvals/${id}`,
      decide_url: `/v1/approvals/${id}/decide`,
    };
    await storeDedup(env, "hsk_create", retryKey, 201, resBody, null, now);
    return jsonRes(resBody, 201);
  }

  // 2. List pending approval requests for HexCore device receiver
  if (p === "/v1/approvals/pending" && req.method === "GET") {
    const auth = await authenticateReaderOrDecider(req, env, "GET", p, new Uint8Array(0), now, tokenOkFn);
    if (!auth.ok) return jsonRes({ error: auth.error }, auth.status);

    const index = (await kvGetJson(env, PENDING_INDEX_KEY)) || [];
    const pending = [];
    if (Array.isArray(index)) {
      for (const entry of index) {
        if (!entry || typeof entry.id !== "string" || !HSK_ID_RE.test(entry.id)) continue;
        if (typeof entry.expires_at === "number" && entry.expires_at <= now) continue;
        const rec = await kvGetJson(env, `hsk:${entry.id}`);
        if (rec && rec.state === "PENDING" && rec.expires_at > now) {
          pending.push(rec);
        }
      }
    }
    return jsonRes({ pending, count: pending.length, ts: now }, 200);
  }

  // 3. Poll a single handshake approval by id
  const mGet = p.match(/^\/v1\/approvals\/(hsk_[0-9a-f]{12,24})$/);
  if (mGet && req.method === "GET") {
    const auth = await authenticateReaderOrDecider(req, env, "GET", p, new Uint8Array(0), now, tokenOkFn);
    if (!auth.ok) return jsonRes({ error: auth.error }, auth.status);

    const rec = await kvGetJson(env, `hsk:${mGet[1]}`);
    if (!rec) return jsonRes({ error: "not_found" }, 404);
    if (rec.state === "PENDING" && rec.expires_at <= now) {
      return jsonRes({ ...rec, state: "EXPIRED", updated_at: now }, 200);
    }
    return jsonRes(rec, 200);
  }

  // 4. Record signed APPROVED / DENIED decision from HexCore
  const mDecide = p.match(/^\/v1\/approvals\/(hsk_[0-9a-f]{12,24})\/decide$/);
  if (mDecide && req.method === "POST") {
    const rawBuf = await req.arrayBuffer();
    if (rawBuf.byteLength === 0 || rawBuf.byteLength > MAX_DECIDE_BODY) {
      return jsonRes({ error: "bad_size" }, 413);
    }
    const rawBytes = new Uint8Array(rawBuf);
    const auth = await authenticateReaderOrDecider(req, env, "POST", p, rawBytes, now, tokenOkFn);
    if (!auth.ok) return jsonRes({ error: auth.error }, auth.status);

    const id = mDecide[1];
    const rec = await kvGetJson(env, `hsk:${id}`);
    if (!rec) return jsonRes({ error: "not_found" }, 404);
    if (rec.expires_at <= now) return jsonRes({ error: "expired" }, 410);
    if (rec.state !== "PENDING") return jsonRes({ error: "already_decided", state: rec.state }, 409);

    let body;
    try {
      body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes));
    } catch {
      return jsonRes({ error: "bad_json" }, 400);
    }

    const decision = body?.decision;
    if (decision !== "APPROVED" && decision !== "DENIED") {
      return jsonRes({ error: "bad_decision" }, 400);
    }
    const auditorSeatRaw = body?.auditor_seat;
    let auditorSeat = "";
    if (auditorSeatRaw !== undefined) {
      if (typeof auditorSeatRaw !== "string" || !SEAT_RE.test(auditorSeatRaw.trim())) {
        return jsonRes({ error: "bad_fields" }, 400);
      }
      auditorSeat = auditorSeatRaw.trim();
      const phSeat = findPlaceholder(auditorSeat);
      if (!phSeat.ok) {
        return jsonRes({ error: "placeholder_detected", gate: phSeat.gate }, 422);
      }
    }
    const effectiveAuditorSeat = auditorSeat || auth.agent;
    if (
      effectiveAuditorSeat.toLowerCase() === rec.requester_seat.toLowerCase() ||
      auth.agent.toLowerCase() === rec.requester_seat.toLowerCase()
    ) {
      return jsonRes(
        {
          error: "seat_separation_violation",
          detail: "auditor_seat must differ from requester_seat",
        },
        403
      );
    }
    const note = typeof body?.note === "string" ? body.note.trim() : "";
    if (note.length > 512) return jsonRes({ error: "bad_fields" }, 400);
    if (note) {
      const ph = findPlaceholder(note);
      if (!ph.ok) return jsonRes({ error: "placeholder_detected", gate: ph.gate }, 422);
    }

    const sig = auth.sig || (typeof body?.sig === "string" && SIG_RE.test(body.sig.trim()) ? body.sig.trim() : null);
    if (auth.mode === "ed25519" && !sig) {
      return jsonRes({ error: "bad_signature" }, 401);
    }

    const receipt = await recordAuditReceipt(env, {
      action: `handshake:${decision.toLowerCase()}`,
      target: `${rec.repo}#${rec.pr_number}:${rec.sha256_12}`,
      actor: effectiveAuditorSeat,
      preapproved: false,
      nonInteractive: false,
      sessionId: null,
      now,
    });

    const updated = {
      ...rec,
      state: decision,
      updated_at: now,
      decision: {
        decision,
        auth_mode: auth.mode,
        device_id: auth.agent,
        ts: auth.ts,
        ...(sig ? { sig } : {}),
        receipt_id: receipt.receipt_id,
        ...(note ? { note } : {}),
      },
    };

    const remainingTtl = Math.max(HANDSHAKE_MIN_TTL_S, rec.expires_at - now);
    await kvPutSafe(env, `hsk:${id}`, updated, remainingTtl);
    await updatePendingIndex(env, now, null, id);

    return jsonRes(updated, 200, { "x-horus-audit-receipt": receipt.receipt_id });
  }

  if (p === "/v1/approvals/pending") {
    return jsonRes({ error: "method_not_allowed" }, 405, { allow: "GET" });
  }
  if (p === "/v1/approvals/handshake" || /^\/v1\/approvals\/hsk_[0-9a-f]{12,24}\/decide$/.test(p)) {
    return jsonRes({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  if (/^\/v1\/approvals\/hsk_[0-9a-f]{12,24}$/.test(p)) {
    return jsonRes({ error: "method_not_allowed" }, 405, { allow: "GET" });
  }
  return null;
}
