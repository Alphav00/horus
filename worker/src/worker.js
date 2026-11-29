import { handleConverge } from "./converge.js";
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
  async fetch(req, env) {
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
      if (p === "/robots.txt") {
        return new Response("User-agent: *\nAllow: /\nDisallow: /converge/\nSitemap: https://horus.pathofphi.com/sitemap.xml\n",
          { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
      }
      if (p === "/sitemap.xml") {
        const u = ["/", "/.well-known/horus.json", ...Object.keys(BLOK_FILES)];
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

const HTML = `<!doctype html>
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
<h2>Map overview</h2>
<p>Chart <code>lat/01</code>. Datum: <code>https://horus.pathofphi.com</code>. Nodes in range are listed in the chart; routes outside it are not part of this Lattice.</p>
<p>Not part of this beacon: <code>games.pathofphi.com</code>, the <code>pathofphi.com</code> apex and <code>mcp.pathofphi.com/cerberus</code>.</p>
</body>
</html>`;
