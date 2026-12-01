// Contract route test. Run from tests/ after building tests/build/new.mjs (see tests/README.md):
//   node contracts.mjs
// Checks deploy/worker.candidate.js (what gets deployed) and the unbundled source build.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as LIVE from "../live/worker.bundle.js";
import * as CAND from "../deploy/worker.candidate.js";
import * as SRC from "./build/new.mjs";
import { build, CALL } from "../tools/gen-contract.mjs";

globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };
const mkEnv = () => { const m = new Map([["alias", '{"v":"h3","seq":737}'], ["epoch:737:json", '{"seq":737}'], ["epoch:737:sig", "x".repeat(86)], ["cas/manifests/" + "a".repeat(64), "{}"]]);
  return { HORUS: { get: async (k, o) => { const v = m.get(k); if (v === undefined) return null; return o && o.type === "arrayBuffer" ? new TextEncoder().encode(v).buffer : v; }, put: async (k, v) => m.set(k, v) }, PREFIX_SALT: "s", HORUS_PUBLISH_TOKEN: "t" }; };
const ctx = { waitUntil() {} };
const U = "https://horus.pathofphi.com";
const P = "/contracts/silas-vance-answers.schema.json";
const FILE = readFileSync(new URL("../contracts/silas-vance-answers.schema.json", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");
const canon = (b) => { const sortk = (v) => Array.isArray(v) ? v.map(sortk) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortk(v[k])])) : v;
  return sha(Buffer.from(JSON.stringify(sortk(JSON.parse(b.toString("utf8")))), "utf8")); };
const CANON = "e19d763fc33b1c14312dacd2af69f4b39f20e88f80ab886330120c83f67a1900";
const call = (W, method, path = P) => W.default.fetch(new Request(U + path, { method }), mkEnv(), ctx);

let pass = 0, fail = 0;
const ok = (cond, name) => { if (cond) pass++; else { fail++; console.log("FAIL", name); } };

// 1. Embedded copies match the repo file; candidate = live bundle + the contract block only.
const g = build();
ok(readFileSync(new URL("../worker/src/contract-schema.js", import.meta.url), "utf8") === g.srcModule, "drift: worker/src/contract-schema.js");
ok(readFileSync(new URL("../deploy/worker.candidate.js", import.meta.url), "utf8") === g.candidate, "drift: deploy/worker.candidate.js");
const cand = readFileSync(new URL("../deploy/worker.candidate.js", import.meta.url), "utf8");
ok(cand.replace(g.block, "").replace(CALL, "") === readFileSync(new URL("../live/worker.bundle.js", import.meta.url), "utf8"), "candidate minus contract block == live bundle");
ok(canon(FILE) === CANON, "repo schema canonical sha256");

// 2. The route, on both the deploy candidate and the source build.
for (const [name, W] of [["candidate", CAND], ["src", SRC]]) {
  const r = await call(W, "GET"); const body = Buffer.from(await r.arrayBuffer());
  ok(r.status === 200, name + " GET 200");
  ok(body.equals(FILE), name + " GET body == repo file bytes");
  ok(canon(body) === CANON, name + " GET body canonical sha256");
  ok(r.headers.get("etag") === '"' + sha(body) + '"', name + " ETag == sha256(body)");
  ok(r.headers.get("content-type") === "application/schema+json; charset=utf-8", name + " content-type");
  ok(r.headers.get("access-control-allow-origin") === "*", name + " CORS");
  ok(r.headers.get("cache-control") === "public, max-age=300", name + " cache-control");
  ok([...r.headers.keys()].sort().join() === "access-control-allow-origin,cache-control,content-type,etag", name + " no other headers");
  const h = await call(W, "HEAD"); const hb = Buffer.from(await h.arrayBuffer());
  ok(h.status === 200 && hb.length === 0, name + " HEAD 200 empty body");
  ok(JSON.stringify([...h.headers]) === JSON.stringify([...r.headers]), name + " HEAD headers == GET headers");
  for (const m of ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"]) {
    const x = await call(W, m);
    ok(x.status === 405 && x.headers.get("allow") === "GET, HEAD", name + " " + m + " 405 Allow");
  }
  const q = await call(W, "GET", P + "?v=1");
  ok(q.status === 200, name + " GET with query string 200");
}

// 3. Every other route answers exactly as the live bundle does (status, headers, body).
const reqs = [["GET", "/"], ["HEAD", "/"], ["GET", "/robots.txt"], ["GET", "/sitemap.xml"], ["GET", "/skills"], ["GET", "/skills/"], ["GET", "/skills.json"], ["GET", "/.well-known/horus.json"], ["GET", "/.well-known/horus/737.json"], ["GET", "/.well-known/horus/737.json.sig"], ["GET", "/.well-known/horus/9.json"], ["GET", "/blok/studio"], ["GET", "/blok/studio/"], ["GET", "/blok/"], ["GET", "/blok/index.json"], ["GET", "/v1/manifests/" + "a".repeat(64)], ["HEAD", "/v1/manifests/" + "a".repeat(64)], ["GET", "/v1/manifests/" + "b".repeat(64)], ["GET", "/v1/artifacts/" + "a".repeat(64)], ["PUT", "/v1/manifests/" + "c".repeat(64)], ["DELETE", "/v1/manifests/" + "a".repeat(64)], ["GET", "/converge"], ["POST", "/api/horus/sighting"], ["GET", "/nope"],
  ["GET", "/contracts/"], ["GET", "/contracts"], ["GET", "/contracts/other.schema.json"], ["GET", P + "/"], ["GET", "/CONTRACTS/silas-vance-answers.schema.json"], ["POST", "/contracts/other.schema.json"]];
const sm = await (await call(LIVE, "GET", "/sitemap.xml")).text();
for (const x of sm.matchAll(/<loc>https:\/\/horus\.pathofphi\.com([^<]+)<\/loc>/g)) reqs.push(["GET", x[1]]);
let regress = 0;
for (const [m, p] of reqs) {
  const out = [];
  for (const W of [LIVE, CAND, SRC]) { const r = await call(W, m, p); out.push(r.status + "|" + JSON.stringify([...r.headers]) + "|" + (m === "HEAD" ? "" : await r.text())); }
  if (!(out[0] === out[1] && out[0] === out[2])) { regress++; console.log("DIFF", m, p, out.map((o) => o.slice(0, 60))); }
}
ok(regress === 0, "other routes unchanged");
console.log("other routes", reqs.length, "diffs", regress);
console.log("checks", pass + fail, "pass", pass, "fail", fail);
process.exit(fail ? 1 : 0);
