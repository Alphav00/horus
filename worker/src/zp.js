// Zero-placeholder gate (ZP-01..06), Worker side.
// Reads the shared rule table contracts/zp-rules.json, the same file the signer and
// contracts/check.py load, so the three cannot drift. esbuild inlines the JSON at build time.
import ZP_TABLE from "../../contracts/zp-rules.json" with { type: "json" };

export const ZP_RULE_IDS = ["ZP-01", "ZP-02", "ZP-03", "ZP-04", "ZP-05", "ZP-06"];

function compile(table) {
  const rules = table && Array.isArray(table.rules) ? table.rules : null;
  if (!rules || rules.map((r) => r.id).join() !== ZP_RULE_IDS.join()) {
    throw new Error("ZP rule table must list ZP-01..ZP-06 in order");
  }
  return rules.map((r) => {
    if (!Array.isArray(r.patterns) || !r.patterns.length) throw new Error(r.id + " has no patterns");
    return {
      id: r.id,
      patterns: r.patterns.map((p) => new RegExp(p, "gu")),
      allow: r.hint_allow ? new RegExp(r.hint_allow, "u") : null,
    };
  });
}

const RULES = compile(ZP_TABLE);

// Chi, 2026-12-09: uploads and approvals enforce only these; the signer and check.py use all six.
export const ZP_UPLOAD_RULES = (() => {
  const ids = ZP_TABLE.upload_rules;
  if (!Array.isArray(ids) || !ids.length || ids.some((id) => !ZP_RULE_IDS.includes(id))) {
    throw new Error("ZP rule table upload_rules must list known rule ids");
  }
  return Object.freeze([...ids]);
})();

const HINT_LOOKBACK = 200; // bounded so the hint check stays linear on large inputs

function segmentBefore(text, pos) {
  const lo = Math.max(0, pos - HINT_LOOKBACK);
  const win = text.slice(lo, pos);
  const start = Math.max(...["\n", "\"", "'", "`", ">"].map((c) => win.lastIndexOf(c))) + 1;
  return win.slice(start);
}

// Returns zp_checks shaped as gate-zp-macro, plus a diagnostic `first` match per rule.
export function evaluateZp(text) {
  if (typeof text !== "string") throw new TypeError("ZP gate scans decoded text");
  const out = {};
  for (const rule of RULES) {
    const hits = [];
    for (const re of rule.patterns) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        if (rule.allow && rule.allow.test(segmentBefore(text, m.index))) continue;
        hits.push(m[0]);
      }
    }
    out[rule.id] = { rule_id: rule.id, violation_count: hits.length, passed: hits.length === 0, first: hits.length ? hits[0] : null };
  }
  out.utf8_bom_count = out["ZP-05"].violation_count;
  out.html_entity_count = out["ZP-06"].violation_count;
  return out;
}

// First failing rule among `ids` (default all six), in ZP order, or { ok: true }.
export function findZpViolation(text, ids = ZP_RULE_IDS) {
  if (typeof text !== "string" || !text.length) return { ok: true };
  const res = evaluateZp(text);
  for (const id of ZP_RULE_IDS) {
    if (!ids.includes(id)) continue;
    if (!res[id].passed) return { ok: false, gate: id, match: res[id].first };
  }
  return { ok: true };
}
