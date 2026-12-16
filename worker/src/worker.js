import { handleConverge } from "./converge.js";
import {
  APPROVAL_TTL_S,
  checkDedup,
  checkPreapproved,
  checkSessionGrant,
  findPlaceholder,
  getRetryKey,
  getSessionId,
  handleApprovals,
  kvPutSafe,
  recordAuditReceipt,
  sha256_12,
  storeDedup,
  storeSessionGrant,
  wantsAsync,
} from "./gates.js";
import { handleGateEvaluate } from "./envelope.js";
import { handleHandshake } from "./approval_handshake.js";
import { handleStigmergic } from "./stigmergic.js";
import { handleBlok, BLOK_FILES } from "./blok.js";
import { STUDIO_HTML } from "./studio.js";
// Worker `horus`: Layers 2 and 3 of the Horus Lattice Beacon.
// It serves what the bld-golden signer wrote to KV and records signed sightings.
// It holds no signing key and never writes a chart, a signature or DNS.
//
// KV keys (binding HORUS):
//   alias              latest chart bytes (copy of epoch:<seq>:json)
//   epoch:<seq>:json   immutable chart bytes
//   epoch:<seq>:sig    Ed25519 signature over those bytes, base64url, 86 chars
//   agent:<agent_id>   that agent's Ed25519 public key, base64url (raw 32 bytes)
//   s:<bucket>:<agent> one sighting per agent per window; expires on its own
//   cap:<yyyymmdd>     count of sighting-related KV writes today (UTC)

const WINDOW_S = 300;        // {WINDOW_SECONDS}: one fixed bucket per agent
const TS_TOLERANCE_S = 300;  // |now - X-Horus-Ts| allowed on a sighting
const MAX_BODY = 1024;
// KV write budget. Each recorded sighting costs 2 writes (the record and the
// counter), so 500 leaves room for the ~144 epoch writes a day.
const DAILY_SIGHTING_WRITES = 500;
const CERBERUS_MODES = ["legacy", "shadow", "cerberus"];

const json = (body, status = 200, extra = {}) =>
  new Response(body, { status, headers: { "content-type": "application/json", ...extra } });
const NO_STORE = { "cache-control": "no-store" };

const b64u = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256hex = async (data) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data));

// First 48 bits of an IPv6 address, zero-padded.
function ip48(ip) {
  const [head, tail = ""] = ip.split("::");
  const a = head ? head.split(":") : [];
  const b = tail ? tail.split(":") : [];
  const full = [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill("0"), ...b];
  return full.slice(0, 3).map((x) => x.padStart(4, "0")).join(":");
}

export default {
  async fetch(req, env, ctx) {
const CAS = /^\/v1\/(artifacts|manifests)\/([0-9a-f]{64})(\.(?:py|md|json|xml|txt|js|zip))?$/;
const TYPES = { py: "text/plain; charset=utf-8", md: "text/plain; charset=utf-8", json: "application/json",
  xml: "text/plain; charset=utf-8", txt: "text/plain; charset=utf-8", js: "text/plain; charset=utf-8", zip: "application/zip" };
const MAX = 1 << 20;          // 1 MiB per object
const CAS_CAP = 100;          // CAS writes per UTC day, separate from the 500/day sighting cap
const SAFE = { "content-security-policy": "sandbox; default-src 'none'", "x-content-type-options": "nosniff",
  "access-control-allow-origin": "*" };
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
async function tokenOk(req, env) {
  const h = req.headers.get("authorization") || "";
  if (!env.HORUS_PUBLISH_TOKEN || !h.startsWith("Bearer ")) return false;
  const e = new TextEncoder();
  const a = await crypto.subtle.digest("SHA-256", e.encode(h.slice(7)));
  const b = await crypto.subtle.digest("SHA-256", e.encode(env.HORUS_PUBLISH_TOKEN));
  return crypto.subtle.timingSafeEqual(a, b);
}
const busy = () => new Response("storage busy", { status: 503, headers: { "retry-after": "3600", ...SAFE } });

const reqPath = new URL(req.url).pathname;
if (
  reqPath === "/v1/approvals/pending" ||
  reqPath === "/v1/approvals/handshake" ||
  /^\/v1\/approvals\/hsk_[0-9a-f]{12,24}(\/decide)?$/.test(reqPath)
) {
  const res = await handleHandshake(req, env, Math.floor(Date.now() / 1000), tokenOk);
  if (res) return res;
}
if (reqPath === "/v1/approvals" || reqPath.startsWith("/v1/approvals/")) {
  return handleApprovals(req, env, Math.floor(Date.now() / 1000), tokenOk);
}
if (reqPath === "/v1/gate/evaluate") return handleGateEvaluate(req, env, Date.now(), tokenOk);
if (reqPath.startsWith("/v1/signals") || reqPath.startsWith("/v1/clusters")) {
  const res = await handleStigmergic(req, env, Math.floor(Date.now() / 1000), tokenOk);
  if (res) return res;
}
const m = reqPath.match(CAS);
if (m) {
  const [, kind, hash, ext] = m;
  if (kind === "manifests" && ext) return new Response("manifests take no extension", { status: 400, headers: SAFE });
  if (kind === "artifacts" && !ext) return new Response("artifact needs an extension", { status: 400, headers: SAFE });
  const key = `cas/${kind}/${hash}${ext || ""}`;
  const type = kind === "manifests" ? "application/json" : TYPES[ext.slice(1)];
  if (req.method === "GET" || req.method === "HEAD") {
    const u = new URL(req.url), cache = caches.default, ck = new Request(u.origin + u.pathname, { method: "GET" });
    let res = await cache.match(ck);
    if (!res) {
      let v;
      try { v = await env.HORUS.get(key, { type: "arrayBuffer" }); } catch { return busy(); }
      res = v
        ? new Response(v, { status: 200, headers: { "content-type": type, "cache-control": "public, max-age=31536000, immutable",
            "content-disposition": "attachment", "x-content-sha256": hash, ...SAFE } })
        : new Response("not found", { status: 404, headers: { "cache-control": "public, max-age=60", ...SAFE } });
      ctx.waitUntil(cache.put(ck, res.clone()));
    }
    return req.method === "HEAD" ? new Response(null, { status: res.status, headers: res.headers }) : res;
  }
  if (req.method === "PUT") {
    if (!(await tokenOk(req, env))) return new Response("forbidden", { status: 403, headers: SAFE });
    const now = Math.floor(Date.now() / 1000);
    const retryKey = getRetryKey(req);
    const dedup = await checkDedup(env, "cas:" + key, retryKey);
    if (dedup) {
      return new Response(typeof dedup.body === "string" ? dedup.body : JSON.stringify(dedup.body), {
        status: dedup.status,
        headers: {
          ...SAFE,
          "x-horus-deduplicated": "true",
          ...(dedup.receipt_id ? { "x-horus-audit-receipt": dedup.receipt_id } : {}),
        },
      });
    }
    if (Number(req.headers.get("content-length") || 0) > MAX) return new Response("too large", { status: 413, headers: SAFE });
    const body = await req.arrayBuffer();
    if (body.byteLength === 0 || body.byteLength > MAX) return new Response("bad size", { status: 413, headers: SAFE });
    if (hex(await crypto.subtle.digest("SHA-256", body)) !== hash) return new Response("hash mismatch", { status: 422, headers: SAFE });
    const isText = kind === "manifests" || (ext && ext !== ".zip");
    let decoded = "";
    if (isText) {
      try { decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body); }
      catch { return new Response("invalid utf-8", { status: 422, headers: SAFE }); }
      // ZP runs before JSON.parse so a BOM-prefixed manifest is reported as ZP-05.
      const ph = findPlaceholder(decoded);
      if (!ph.ok) {
        return json(JSON.stringify({ error: "placeholder_detected", gate: ph.gate, match: ph.match }), 422, SAFE);
      }
      if (kind === "manifests") {
        try { JSON.parse(decoded); }
        catch { return new Response("manifest not JSON", { status: 422, headers: SAFE }); }
      }
    }
    const flags = checkPreapproved(req);
    const sessionId = getSessionId(req);
    const grant = await checkSessionGrant(env, sessionId, "cas:put", now);
    if (wantsAsync(req) && !flags.preapproved && !grant) {
      const approvalId = "apr_" + await sha256_12("cas:put|" + key + "|" + (sessionId || "") + "|" + now);
      await kvPutSafe(env, "approval:" + approvalId, {
        schema_version: 1,
        approval_id: approvalId,
        status: "pending",
        queue_state: "queued",
        action: "cas:put",
        target: key,
        session_id: sessionId,
        non_interactive: flags.nonInteractive,
        created_at: now,
        expires_at: now + APPROVAL_TTL_S,
        updated_at: now,
      }, APPROVAL_TTL_S);
      const qBody = { status: "pending", queue_state: "queued", approval_id: approvalId, poll_url: "/v1/approvals/" + approvalId, retry_after_s: 5 };
      await storeDedup(env, "cas:" + key, retryKey, 202, qBody, null, now);
      return json(JSON.stringify(qBody), 202, { ...SAFE, "retry-after": "5", ...NO_STORE });
    }
    let receiptId = null;
    const extraHeaders = {};
    if (flags.preapproved || grant) {
      const receipt = await recordAuditReceipt(env, {
        action: "cas:put",
        target: key,
        actor: grant ? "session_grant" : "preapproved_bypass",
        preapproved: flags.preapproved,
        nonInteractive: flags.nonInteractive,
        sessionId,
        now,
      });
      receiptId = receipt.receipt_id;
      extraHeaders["x-horus-audit-receipt"] = receiptId;
      if (grant) extraHeaders["x-horus-grant-cache"] = "hit";
      if (sessionId && !grant) await storeSessionGrant(env, sessionId, "cas:put", receiptId, now);
    }
    try {
      if (await env.HORUS.get(key, { type: "arrayBuffer" })) {
        await storeDedup(env, "cas:" + key, retryKey, 200, "exists", receiptId, now);
        return new Response("exists", { status: 200, headers: { ...SAFE, ...extraHeaders } });
      }
      const capKey = "cascap:" + new Date().toISOString().slice(0, 10);
      const used = Number((await env.HORUS.get(capKey)) || 0);
      if (used >= CAS_CAP) return busy();
      try { await env.HORUS.put(capKey, String(used + 1), { expirationTtl: 172800 }); } catch { /* 1 write/s per key: tolerate, object still stored */ }
      await env.HORUS.put(key, body);
    } catch { return busy(); }
    await storeDedup(env, "cas:" + key, retryKey, 201, "stored", receiptId, now);
    return new Response("stored", { status: 201, headers: { ...SAFE, ...extraHeaders } });
  }
  return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD, PUT", ...SAFE } });
}


    const p = new URL(req.url).pathname;

    if (req.method === "GET" || req.method === "HEAD") {
      if (p === "/") {
        return new Response(HTML, {
          headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" },
        });
      }
      if (p === "/.well-known/horus.json") {
        const v = await env.HORUS.get("alias");
        return v
          ? json(v, 200, { "cache-control": "public, max-age=60" })
          : json('{"error":"no_epoch"}', 404, NO_STORE);
      }
      if (p === "/.well-known/horus.json.sig") {
        const a = await env.HORUS.get("alias");
        if (!a) return json('{"error":"no_epoch"}', 404, NO_STORE);
        let seq;
        try {
          seq = JSON.parse(a).gate.seq;
        } catch {
          return json('{"error":"no_epoch"}', 404, NO_STORE);
        }
        if (!Number.isInteger(seq) || !/^[1-9][0-9]{0,5}$/.test(String(seq))) return json('{"error":"no_epoch"}', 404, NO_STORE);
        const v = await env.HORUS.get(`epoch:${seq}:sig`);
        return v
          ? new Response(v, {
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "public, max-age=60",
            },
          })
          : json('{"error":"no_epoch"}', 404, NO_STORE);
      }
      if (p === "/robots.txt") {
        return new Response("User-agent: *\nAllow: /\nDisallow: /converge/\nSitemap: https://horus.pathofphi.com/sitemap.xml\n",
          { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
      }
      if (p === "/skills" || p === "/skills/") {
        return new Response(SKILLS_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300", "x-content-type-options": "nosniff" } });
      }
      if (p === "/skills.json") {
        return new Response(SKILLS_JSON, { headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300", "access-control-allow-origin": "*", "x-content-type-options": "nosniff" } });
      }
      if (p === "/sitemap.xml") {
        const u = ["/", "/.well-known/horus.json", "/skills", "/skills.json", ...SKILLS.map((s) => new URL(s.manifest).pathname), ...Object.keys(BLOK_FILES)];
        const x = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
          + u.map((q) => "  <url><loc>https://horus.pathofphi.com" + q + "</loc></url>").join("\n") + "\n</urlset>\n";
        return new Response(x, { headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=3600" } });
      }
      if (p === "/blok/studio") return Response.redirect("https://horus.pathofphi.com/blok/studio/", 301);
      if (p === "/blok/studio/" || p === "/blok/studio/index.html") {
        return new Response(STUDIO_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300", "x-content-type-options": "nosniff" } });
      }
      if (p.startsWith("/blok/")) {
        const r = handleBlok(p);
        if (r) return r;
      }
      const m = p.match(/^\/\.well-known\/horus\/([1-9][0-9]{0,5})\.json(\.sig)?$/);
      if (m) {
        const v = await env.HORUS.get(`epoch:${m[1]}:${m[2] ? "sig" : "json"}`);
        if (!v) return json('{"error":"no_epoch"}', 404, NO_STORE);
        return new Response(v, {
          headers: {
            "content-type": m[2] ? "text/plain; charset=utf-8" : "application/json",
            "cache-control": "public, max-age=31536000, immutable",
          },
        });
      }
    }

    if (p === "/converge" || p === "/converge/mint") return handleConverge(req, env);
    if (p === "/api/horus/sighting" && req.method === "POST") return sighting(req, env);

    return json('{"error":"not_found"}', 404, NO_STORE);
  },
};

async function sighting(req, env) {
  const agent = req.headers.get("x-horus-agent") || "";
  const sig = req.headers.get("x-horus-sig") || "";
  const ts = req.headers.get("x-horus-ts") || "";
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(agent) || !/^[A-Za-z0-9_-]{86}$/.test(sig) || !/^[0-9]{10}$/.test(ts)) {
    return json('{"error":"bad_request"}', 400, NO_STORE);
  }
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(ts)) > TS_TOLERANCE_S) return json('{"error":"stale"}', 401, NO_STORE);

  const body = await req.arrayBuffer();
  if (body.byteLength > MAX_BODY) return json('{"error":"too_large"}', 413, NO_STORE);

  const pub = await env.HORUS.get(`agent:${agent}`);
  if (!pub) return json('{"error":"unknown_agent"}', 401, NO_STORE);

  // Signed string: ts|method|path|body_sha256
  const msg = new TextEncoder().encode(`${ts}|POST|/api/horus/sighting|${await sha256hex(body)}`);
  let valid = false;
  try {
    const key = await crypto.subtle.importKey("raw", b64u(pub), { name: "Ed25519" }, false, ["verify"]);
    valid = await crypto.subtle.verify("Ed25519", key, b64u(sig), msg);
  } catch {
    valid = false;
  }
  if (!valid) return json('{"error":"bad_signature"}', 401, NO_STORE);

  // Typed, length-capped fields only. Nothing here is ever echoed into a chart.
  let s;
  try {
    s = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return json('{"error":"bad_json"}', 400, NO_STORE);
  }
  const fieldsOk =
    s && typeof s.ok === "boolean" &&
    Number.isInteger(s.seq) && s.seq >= 0 && s.seq <= 999999 &&
    Number.isFinite(s.latency_ms) && s.latency_ms >= 0 && s.latency_ms <= 60000 &&
    typeof s.node === "string" && /^[A-Za-z0-9_-]{1,16}$/.test(s.node);
  if (!fieldsOk) return json('{"error":"bad_fields"}', 400, NO_STORE);

  // Optional Cerberus fields. Absent is fine; present must match its shape.
  const cerb = {};
  if (s.horus_seq !== undefined) {
    if (!Number.isInteger(s.horus_seq) || s.horus_seq < 0 || s.horus_seq > 999999) {
      return json('{"error":"bad_fields"}', 400, NO_STORE);
    }
    cerb.horus_seq = s.horus_seq;
  }
  if (s.cerberus_receipt_id !== undefined) {
    if (typeof s.cerberus_receipt_id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(s.cerberus_receipt_id)) {
      return json('{"error":"bad_fields"}', 400, NO_STORE);
    }
    cerb.cerberus_receipt_id = s.cerberus_receipt_id;
  }
  if (s.cerberus_mode !== undefined) {
    if (!CERBERUS_MODES.includes(s.cerberus_mode)) {
      return json('{"error":"bad_fields"}', 400, NO_STORE);
    }
    cerb.cerberus_mode = s.cerberus_mode;
  }

  // At most one sighting per agent per window. A duplicate costs 0 writes.
  const k = `s:${Math.floor(now / WINDOW_S)}:${agent}`;
  if (await env.HORUS.get(k)) return json('{"status":"duplicate"}', 200, NO_STORE);

  // No salt, no writes: the prefix hash below would be reversible without it.
  if (!env.PREFIX_SALT) return json('{"error":"misconfigured"}', 500, NO_STORE);

  // Daily write cap. Read first; refuse before any write once the budget is spent.
  // KV is eventually consistent, so a burst can overshoot by a few writes.
  const capKey = `cap:${new Date(now * 1000).toISOString().slice(0, 10).replace(/-/g, "")}`;
  const used = Number(await env.HORUS.get(capKey)) || 0;
  if (used + 2 > DAILY_SIGHTING_WRITES) {
    return json('{"error":"daily_cap"}', 429, { ...NO_STORE, "retry-after": "3600" });
  }
  await env.HORUS.put(capKey, String(used + 2), { expirationTtl: 172800 });

  // Source prefix: /24 for IPv4, /48 for IPv6. Stored as a salted hash, never raw.
  const ip = req.headers.get("cf-connecting-ip") || "";
  const prefix = ip.includes(":") ? ip48(ip) : ip.split(".").slice(0, 3).join(".");
  const ph = (await sha256hex(`${env.PREFIX_SALT}|${prefix}`)).slice(0, 16);

  await env.HORUS.put(
    k,
    JSON.stringify({ ok: s.ok, seq: s.seq, node: s.node, latency_ms: Math.round(s.latency_ms), ph, ts: now, ...cerb }),
    { expirationTtl: WINDOW_S * 2 },
  );
  return json('{"status":"recorded"}', 202, NO_STORE);
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Path of Phi — Horus Lattice</title>
<meta name="description" content="Horus Lattice Beacon for Path of Phi: a signed lighthouse that tells agents where the Lattice is, what state it is in, and how to navigate it.">
<link rel="canonical" href="https://horus.pathofphi.com/">
<link rel="alternate" type="application/json" href="https://horus.pathofphi.com/.well-known/horus.json">
<meta property="og:title" content="Path of Phi — Horus Lattice">
<meta property="og:description" content="A signed lighthouse for the Path of Phi Lattice.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://horus.pathofphi.com/">
<script type="application/ld+json">
{"@context":"https://schema.org","@graph":[
{"@type":"Organization","@id":"https://horus.pathofphi.com/#org","name":"Path of Phi","url":"https://horus.pathofphi.com/"},
{"@type":"WebSite","@id":"https://horus.pathofphi.com/#site","name":"Path of Phi — Horus Lattice","url":"https://horus.pathofphi.com/","publisher":{"@id":"https://horus.pathofphi.com/#org"}}
]}
</script>
<style>body{font:16px/1.6 system-ui,sans-serif;max-width:42rem;margin:0 auto;padding:1.5rem}code{font-family:ui-monospace,monospace}</style>
</head>
<body>
<h1>Path of Phi — Horus Lattice</h1>
<p>This is the Horus Lattice Beacon, the lighthouse for the Path of Phi Lattice. Every observer orients through five invariants before acting: <strong>light, period, range, use, map</strong>.</p>
<h2>How to read the light</h2>
<ol>
<li><strong>Beacon:</strong> the DNS TXT record at <code>_horus.pathofphi.com</code> carries the current signed epoch.</li>
<li><strong>Chart:</strong> <a href="/.well-known/horus.json">/.well-known/horus.json</a> points to the latest epoch. The immutable copy and its signature are at <code>/.well-known/horus/&lt;seq&gt;.json</code> and <code>.json.sig</code>.</li>
<li><strong>Verify, then navigate:</strong> check the signature, the expiry and the hash before taking any step. If any check fails, stop.</li>
</ol>
<h2>Skills</h2>
<p>Published skill bundles: <a href="/skills">/skills</a> (machine index <a href="/skills.json">/skills.json</a>).</p>
<h2>Map overview</h2>
<p>Chart <code>lat/01</code>. Datum: <code>https://horus.pathofphi.com</code>. Nodes in range are listed in the chart; routes outside it are not part of this Lattice.</p>
<p>Not part of our beacon: <code>games.pathofphi.com</code>, the <code>pathofphi.com</code> apex and <code>mcp.pathofphi.com/cerberus</code>.</p>
</body>
</html>`;
const SKILLS = Object.freeze([{ name: "master-blok-generator", version: "0.2", manifest: "https://horus.pathofphi.com/v1/manifests/756879db2cae6ca3c77057c70c10d65ba89968d817a46c94a1ff234686d74dc7", bundle: "https://horus.pathofphi.com/v1/artifacts/1bbef73e7b305d7900c6f93f6818404451b3defccee25a07800b8d0fc9846e62.zip" }]);
const SKILLS_JSON = JSON.stringify({ kind: "horus-skills-index", signed: false, note: "Unsigned convenience index. Verify each manifest by its sha256 path before use.", skills: SKILLS }, null, 2) + "\n";
const escH = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" })[c]);
const SKILLS_HTML = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Horus skills</title><link rel=\"alternate\" type=\"application/json\" href=\"https://horus.pathofphi.com/skills.json\"></head><body><h1>Horus skills</h1><p>Content-addressed skill bundles. Each URL path is the sha256 of its bytes. Machine index: <a href=\"/skills.json\">/skills.json</a> (unsigned).</p><ul>" + SKILLS.map((s) => "<li><strong>" + escH(s.name) + "</strong> v" + escH(s.version) + ": <a href=\"" + escH(s.manifest) + "\">manifest</a> \u00b7 <a href=\"" + escH(s.bundle) + "\">bundle</a></li>").join("") + "</ul></body></html>\n";
