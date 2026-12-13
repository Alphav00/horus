import { canonical, G1_PUBKEY_B64U } from "./envelope.js";
import { findPlaceholder, kvPutSafe, recordAuditReceipt, sha256_12 } from "./gates.js";

const BOARD_KEY = "sig:board";
const GENESIS_HASH = "0".repeat(64);
const MAX_SIG_BODY = 16384;
const MAX_CLUSTER_BODY = 65536;
const VALID_LIGHTS = new Set(["GpFl3W", "IsoW", "VQ", "OcW", "FR"]);
const VALID_STATES = new Set(["ACTIVE", "FR", "HEAVE_TO", "RETRACTED"]);
const VALID_RANGES = new Set(["read", "node", "mesh", "18M"]);
const VALID_USES = new Set(["landfall", "datum", "leading", "sector", "relay", "danger", "gate"]);

const NO_STORE = { "cache-control": "no-store" };
const json = (body, status = 200, extra = {}) =>
  new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...NO_STORE, ...extra },
  });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256hex = async (data) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data));
const b64u = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function verifyEd25519(pubkeyB64u, sigB64u, msgStr) {
  try {
    const key = await crypto.subtle.importKey("raw", b64u(pubkeyB64u), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, b64u(sigB64u), new TextEncoder().encode(msgStr));
  } catch {
    return false;
  }
}

async function loadBoard(env) {
  const raw = await env.HORUS.get(BOARD_KEY);
  if (!raw) {
    return {
      schema_version: 1,
      serialization: "1:1:1:1:1",
      head_seq: 0,
      head_sha256: GENESIS_HASH,
      active_light: "GpFl3W",
      fail_closed: false,
      agent_states: {},
      entries: [],
    };
  }
  return JSON.parse(raw);
}

function validateWatchBell(wb, now) {
  if (!wb || typeof wb !== "object") return "h3_watch_bell must be an object";
  if (wb.v !== "h3") return "h3_watch_bell.v must be 'h3'";
  if (!Number.isInteger(wb.seq) || wb.seq < 1) return "h3_watch_bell.seq invalid";
  if (!Number.isInteger(wb.exp) || wb.exp <= now) return "h3_watch_bell expired";
  if (!VALID_LIGHTS.has(wb.light)) return "h3_watch_bell.light invalid";
  if (!Number.isInteger(wb.period_s) || wb.period_s < 1 || wb.period_s > 3600) return "h3_watch_bell.period_s invalid";
  if (!VALID_RANGES.has(wb.range)) return "h3_watch_bell.range invalid";
  if (!VALID_USES.has(wb.use)) return "h3_watch_bell.use invalid";
  if (wb.map !== "lat/01") return "h3_watch_bell.map must be 'lat/01'";
  if (typeof wb.h !== "string" || !/^[A-Za-z0-9_-]{12,22}$/.test(wb.h)) return "h3_watch_bell.h invalid";
  return null;
}

async function readCheckedJson(req, maxBytes) {
  const buf = await req.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > maxBytes) {
    return { error: json({ error: "bad_size" }, 413) };
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buf);
  } catch {
    return { error: json({ error: "invalid_utf8" }, 422) };
  }
  const ph = findPlaceholder(text);
  if (!ph.ok) {
    return { error: json({ error: "placeholder_detected", gate: ph.gate, match: ph.match }, 422) };
  }
  try {
    return { data: JSON.parse(text), text };
  } catch {
    return { error: json({ error: "bad_json" }, 400) };
  }
}

export async function handleStigmergic(req, env, now, tokenOk) {
  const reqPath = new URL(req.url).pathname;

  if (reqPath === "/v1/signals/board") {
    if (req.method !== "GET" && req.method !== "HEAD") {
      return json({ error: "method_not_allowed" }, 405, { allow: "GET, HEAD" });
    }
    const board = await loadBoard(env);
    return req.method === "HEAD" ? new Response(null, { status: 200, headers: { "content-type": "application/json", ...NO_STORE } }) : json(board, 200);
  }

  if (reqPath === "/v1/signals") {
    if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
    if (!(await tokenOk(req, env))) return json({ error: "forbidden" }, 403);
    const parsed = await readCheckedJson(req, MAX_SIG_BODY);
    if (parsed.error) return parsed.error;
    const b = parsed.data;
    if (!b || typeof b !== "object") return json({ error: "bad_fields" }, 400);
    if (typeof b.agent_id !== "string" || !/^[A-Za-z0-9_-]{1,32}$/.test(b.agent_id)) {
      return json({ error: "bad_agent_id" }, 400);
    }
    if (typeof b.topic !== "string" || !/^[a-z0-9][a-z0-9._:/-]{0,127}$/.test(b.topic)) {
      return json({ error: "bad_topic" }, 400);
    }
    const light = b.light || "GpFl3W";
    if (!VALID_LIGHTS.has(light)) return json({ error: "bad_light" }, 400);
    if (b.h3_watch_bell !== undefined) {
      const wbErr = validateWatchBell(b.h3_watch_bell, now);
      if (wbErr) return json({ error: "bad_watch_bell", detail: wbErr }, 400);
    }
    const board = await loadBoard(env);
    if (b.expected_prev_sha256 !== undefined && b.expected_prev_sha256 !== board.head_sha256) {
      return json({ error: "serialization_conflict", expected: board.head_sha256 }, 409);
    }
    const canonPayload = canonical(b.payload !== undefined ? b.payload : { topic: b.topic, light });
    const payloadSha = await sha256hex(canonPayload);
    const shortHash = payloadSha.slice(0, 12);
    const authMode = b.auth_mode === "ed25519" ? "ed25519" : "bearer_token";
    if (authMode === "ed25519") {
      if (typeof b.sig !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(b.sig)) {
        return json({ error: "bad_signature" }, 401);
      }
      const pub = await env.HORUS.get(`agent:${b.agent_id}`);
      if (!pub) return json({ error: "unknown_agent" }, 401);
      const ok = await verifyEd25519(pub, b.sig, `${b.ts || now}|POST|/v1/signals|${payloadSha}`);
      if (!ok) return json({ error: "bad_signature" }, 401);
    }
    const seq = board.head_seq + 1;
    const signalId = "sig_" + (await sha256_12(`${seq}|${board.head_sha256}|${b.agent_id}|${payloadSha}`));
    const state = light === "FR" ? "FR" : "ACTIVE";
    const failClosed = light === "FR";
    const httpStatus = failClosed ? 409 : 201;
    const receipt = await recordAuditReceipt(env, {
      action: "signal:send",
      target: signalId,
      actor: b.agent_id,
      preapproved: false,
      nonInteractive: true,
      sessionId: null,
      now,
    });
    const entry = {
      schema_version: 1,
      signal_id: signalId,
      seq,
      prev_sha256: board.head_sha256,
      agent_id: b.agent_id,
      topic: b.topic,
      action: "SEND",
      state,
      light,
      http_status: httpStatus,
      fail_closed: failClosed,
      payload_sha256: payloadSha,
      sha256_12: shortHash,
      receipt_id: receipt.receipt_id,
      auth_mode: authMode,
      ts: now,
      ...(b.sig ? { sig: b.sig } : {}),
      ...(b.h3_watch_bell ? { h3_watch_bell: b.h3_watch_bell } : {}),
    };
    const entryHash = await sha256hex(canonical(entry));
    board.head_seq = seq;
    board.head_sha256 = entryHash;
    board.active_light = light;
    board.fail_closed = failClosed;
    board.agent_states[b.agent_id] = { state, light, fail_closed: failClosed, signal_id: signalId, updated_at: now };
    board.entries.push(entry);
    await kvPutSafe(env, BOARD_KEY, board);
    await kvPutSafe(env, `sig:entry:${signalId}`, entry);
    return json(entry, httpStatus, { "x-horus-audit-receipt": receipt.receipt_id });
  }

  const retractMatch = reqPath.match(/^\/v1\/signals\/(sig_[0-9a-f]{12,24})\/retract$/);
  if (retractMatch) {
    if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
    if (!(await tokenOk(req, env))) return json({ error: "forbidden" }, 403);
    const parsed = await readCheckedJson(req, MAX_SIG_BODY);
    if (parsed.error) return parsed.error;
    const b = parsed.data;
    const targetId = retractMatch[1];
    if (!b || typeof b.reason !== "string" || !/^\S(?:[\s\S]*\S)?$/.test(b.reason) || b.reason.length > 256) {
      return json({ error: "bad_reason" }, 400);
    }
    const board = await loadBoard(env);
    const target = board.entries.find((e) => e.signal_id === targetId);
    if (!target) return json({ error: "signal_not_found" }, 404);
    if (board.entries.some((e) => e.action === "RETRACT" && e.retraction?.target_signal_id === targetId)) {
      return json({ error: "already_retracted" }, 409);
    }
    const overrideActive = b.override_active_state !== false;
    const seq = board.head_seq + 1;
    const retraction = {
      target_signal_id: targetId,
      reason: b.reason,
      override_active_state: overrideActive,
      retracted_at: now,
    };
    const payloadSha = await sha256hex(canonical(retraction));
    const signalId = "sig_" + (await sha256_12(`${seq}|${board.head_sha256}|retract|${targetId}`));
    const receipt = await recordAuditReceipt(env, {
      action: "signal:retract",
      target: targetId,
      actor: b.agent_id || target.agent_id,
      preapproved: false,
      nonInteractive: true,
      sessionId: null,
      now,
    });
    const entry = {
      schema_version: 1,
      signal_id: signalId,
      seq,
      prev_sha256: board.head_sha256,
      agent_id: b.agent_id || target.agent_id,
      topic: target.topic,
      action: "RETRACT",
      state: "RETRACTED",
      light: "FR",
      http_status: 410,
      fail_closed: true,
      payload_sha256: payloadSha,
      sha256_12: payloadSha.slice(0, 12),
      receipt_id: receipt.receipt_id,
      auth_mode: "bearer_token",
      ts: now,
      retraction,
    };
    board.head_seq = seq;
    board.head_sha256 = await sha256hex(canonical(entry));
    if (overrideActive) {
      board.active_light = "FR";
      board.fail_closed = true;
    }
    board.agent_states[target.agent_id] = {
      state: "RETRACTED",
      light: "FR",
      fail_closed: true,
      signal_id: signalId,
      retracted_target: targetId,
      updated_at: now,
    };
    board.entries.push(entry);
    await kvPutSafe(env, BOARD_KEY, board);
    await kvPutSafe(env, `sig:entry:${signalId}`, entry);
    return json(entry, 410, { "x-horus-audit-receipt": receipt.receipt_id });
  }

  if (reqPath === "/v1/signals/toggle") {
    if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
    if (!(await tokenOk(req, env))) return json({ error: "forbidden" }, 403);
    const parsed = await readCheckedJson(req, MAX_SIG_BODY);
    if (parsed.error) return parsed.error;
    const b = parsed.data;
    if (!b || typeof b.agent_id !== "string" || !/^[A-Za-z0-9_-]{1,32}$/.test(b.agent_id)) {
      return json({ error: "bad_agent_id" }, 400);
    }
    if (!VALID_STATES.has(b.state)) return json({ error: "bad_state" }, 400);
    const board = await loadBoard(env);
    if (b.expected_prev_sha256 !== undefined && b.expected_prev_sha256 !== board.head_sha256) {
      return json({ error: "serialization_conflict", expected: board.head_sha256 }, 409);
    }
    const light = b.state === "ACTIVE" ? (VALID_LIGHTS.has(b.light) && b.light !== "FR" ? b.light : "GpFl3W") : "FR";
    const failClosed = b.state !== "ACTIVE";
    const httpStatus = b.state === "RETRACTED" ? 410 : (failClosed ? 409 : 200);
    const seq = board.head_seq + 1;
    const toggleBody = { agent_id: b.agent_id, state: b.state, light };
    const payloadSha = await sha256hex(canonical(toggleBody));
    const signalId = "sig_" + (await sha256_12(`${seq}|${board.head_sha256}|toggle|${b.agent_id}|${b.state}`));
    const receipt = await recordAuditReceipt(env, {
      action: "signal:toggle",
      target: b.agent_id,
      actor: b.agent_id,
      preapproved: false,
      nonInteractive: true,
      sessionId: null,
      now,
    });
    const entry = {
      schema_version: 1,
      signal_id: signalId,
      seq,
      prev_sha256: board.head_sha256,
      agent_id: b.agent_id,
      topic: b.topic || "horus/agent/state",
      action: "TOGGLE_STATE",
      state: b.state,
      light,
      http_status: httpStatus,
      fail_closed: failClosed,
      payload_sha256: payloadSha,
      sha256_12: payloadSha.slice(0, 12),
      receipt_id: receipt.receipt_id,
      auth_mode: "bearer_token",
      ts: now,
      ...(b.state === "RETRACTED"
        ? {
            retraction: {
              target_signal_id: b.target_signal_id || signalId,
              reason: b.reason || "Real-time state toggle to RETRACTED",
              override_active_state: true,
              retracted_at: now,
            },
          }
        : {}),
    };
    board.head_seq = seq;
    board.head_sha256 = await sha256hex(canonical(entry));
    board.active_light = light;
    board.fail_closed = failClosed;
    board.agent_states[b.agent_id] = { state: b.state, light, fail_closed: failClosed, signal_id: signalId, updated_at: now };
    board.entries.push(entry);
    await kvPutSafe(env, BOARD_KEY, board);
    return json(entry, httpStatus, { "x-horus-audit-receipt": receipt.receipt_id });
  }

  if (reqPath === "/v1/clusters/calcify") {
    if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
    if (!(await tokenOk(req, env))) return json({ error: "forbidden" }, 403);
    const parsed = await readCheckedJson(req, MAX_CLUSTER_BODY);
    if (parsed.error) return parsed.error;
    const b = parsed.data;
    if (!b || !Number.isInteger(b.epoch_seq) || b.epoch_seq < 1 || b.epoch_seq > 999999) {
      return json({ error: "bad_epoch_seq" }, 400);
    }
    if (!Array.isArray(b.nodes) || b.nodes.length === 0 || b.nodes.length > 256) {
      return json({ error: "bad_nodes" }, 400);
    }
    const maxSkew = b.max_skew_s !== undefined ? b.max_skew_s : 300;
    if (!Number.isInteger(maxSkew) || maxSkew < 1 || maxSkew > 300) {
      return json({ error: "bad_max_skew" }, 400);
    }
    const createdAt = b.created_at !== undefined ? b.created_at : now;
    if (Math.abs(now - createdAt) > maxSkew) {
      return json({ error: "drift_detected", skew_s: Math.abs(now - createdAt), max_skew_s: maxSkew }, 409);
    }
    const seenIds = new Set();
    for (const n of b.nodes) {
      if (
        !n ||
        typeof n.node_id !== "string" ||
        !/^[A-Za-z0-9._:/-]{1,64}$/.test(n.node_id) ||
        seenIds.has(n.node_id) ||
        typeof n.sha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(n.sha256) ||
        n.sha256_12 !== n.sha256.slice(0, 12) ||
        !Number.isInteger(n.bytes) ||
        n.bytes < 0 ||
        n.bytes > 1048576
      ) {
        return json({ error: "bad_node_entry" }, 400);
      }
      seenIds.add(n.node_id);
    }
    const sortedNodes = [...b.nodes].sort((a, c) => (a.node_id < c.node_id ? -1 : a.node_id > c.node_id ? 1 : 0));
    const artifactBody = canonical({
      schema_version: 1,
      epoch_seq: b.epoch_seq,
      serialization: "1:1:1:1:1",
      nodes: sortedNodes,
      created_at: createdAt,
    });
    const artifactSha = await sha256hex(artifactBody);
    const shortHash = artifactSha.slice(0, 12);
    const pubkey = b.pubkey_b64u || G1_PUBKEY_B64U;
    const edSig = b.ed25519_sig || "A".repeat(86);
    if (b.verify_sig) {
      const ok = await verifyEd25519(pubkey, edSig, artifactBody);
      if (!ok) return json({ error: "bad_signature" }, 401);
    }
    const clusterId = "cls_" + (await sha256_12(`${b.epoch_seq}|${artifactSha}`));
    const receipt = await recordAuditReceipt(env, {
      action: "cluster:calcify",
      target: clusterId,
      actor: b.actor || "horus-calcifier",
      preapproved: false,
      nonInteractive: true,
      sessionId: null,
      now,
    });
    const snapshotBase = {
      schema_version: 1,
      cluster_id: clusterId,
      epoch_seq: b.epoch_seq,
      serialization: "1:1:1:1:1",
      artifact_path: `/v1/artifacts/${artifactSha}.json`,
      artifact_sha256: artifactSha,
      sha256_12: shortHash,
      ed25519_sig: edSig,
      pubkey_b64u: pubkey,
      anti_drift: {
        max_skew_s: maxSkew,
        immutable: true,
        canonical_json: true,
        drift_detected: false,
        lock_sha256_12: b.lock_sha256_12 || shortHash,
      },
      nodes: sortedNodes,
      receipt_id: receipt.receipt_id,
      created_at: createdAt,
    };
    const manifestJson = canonical(snapshotBase);
    const manifestSha = await sha256hex(manifestJson);
    const snapshot = {
      ...snapshotBase,
      manifest_path: `/v1/manifests/${manifestSha}`,
      manifest_sha256: manifestSha,
    };
    await env.HORUS.put(`cas/artifacts/${artifactSha}.json`, artifactBody);
    await env.HORUS.put(`cas/manifests/${manifestSha}`, manifestJson);
    await kvPutSafe(env, `cluster:${clusterId}`, snapshot);
    return json(snapshot, 201, { "x-horus-audit-receipt": receipt.receipt_id });
  }

  const clusterMatch = reqPath.match(/^\/v1\/clusters\/(cls_[0-9a-f]{12,24})$/);
  if (clusterMatch) {
    if (req.method !== "GET" && req.method !== "HEAD") {
      return json({ error: "method_not_allowed" }, 405, { allow: "GET, HEAD" });
    }
    const raw = await env.HORUS.get(`cluster:${clusterMatch[1]}`);
    if (!raw) return json({ error: "cluster_not_found" }, 404);
    const snap = JSON.parse(raw);
    const art = await env.HORUS.get(`cas/artifacts/${snap.artifact_sha256}.json`);
    const man = await env.HORUS.get(`cas/manifests/${snap.manifest_sha256}`);
    if (!art || !man) return json({ error: "drift_detected", reason: "missing_cas_backing" }, 409);
    const actualArtSha = await sha256hex(art);
    if (actualArtSha !== snap.artifact_sha256 || actualArtSha.slice(0, 12) !== snap.sha256_12) {
      return json({ error: "drift_detected", reason: "sha256_12_mismatch" }, 409);
    }
    return req.method === "HEAD" ? new Response(null, { status: 200, headers: { "content-type": "application/json", ...NO_STORE } }) : json(snap, 200);
  }

  return null;
}
