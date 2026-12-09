// ZP-01..06 on the Worker side: same fixtures as contracts/test_zp.py, plus a parity
// check that the JS and Python evaluators give identical results on tricky inputs.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { evaluateZp, findZpViolation, ZP_RULE_IDS, ZP_UPLOAD_RULES } from "../worker/src/zp.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fix = path.join(root, "contracts", "zp-fixtures");
// ignoreBOM keeps a leading U+FEFF so ZP-05 can see it (the default decoder drops it).
const read = (p) => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(p));
const failed = (res) => ZP_RULE_IDS.filter((id) => !res[id].passed);

let n = 0;
const fails = readdirSync(path.join(fix, "fail")).sort();
assert.deepEqual(new Set(fails.map((f) => f.slice(0, 5))), new Set(ZP_RULE_IDS));
for (const f of fails) { assert.deepEqual(failed(evaluateZp(read(path.join(fix, "fail", f)))), [f.slice(0, 5)], f); n++; }
for (const f of readdirSync(path.join(fix, "pass")).sort()) { assert.deepEqual(failed(evaluateZp(read(path.join(fix, "pass", f)))), [], f); n++; }

assert.deepEqual(findZpViolation(""), { ok: true });
assert.equal(findZpViolation("<INSERT_TOKEN>").gate, "ZP-01");
assert.equal(findZpViolation("a &amp; b").gate, "ZP-06");
assert.deepEqual(ZP_UPLOAD_RULES, ["ZP-01", "ZP-05"]);
assert.deepEqual(findZpViolation("a &amp; b", ZP_UPLOAD_RULES), { ok: true });
assert.equal(findZpViolation("\ufeffx", ZP_UPLOAD_RULES).gate, "ZP-05");

const cases = [
  "<INSERT_TOKEN>", "{{ name }}", "${API_KEY}", "// TODO later", "FIXME", "plain text",
  "x...", "...rest", "a....b", "Loading...", "\"Search all\u2026\"", "> Filter...", "end\u2026",
  "<a onclick=\"\">x</a>", "function f() { return; }", "() => { console.log(1); }", "() => { work(); }",
  "<tbody>\n <tr>", "<tbody>{rows}</tbody>", "id='failing_nodes'>7", "\ufeff", "a\ufeffb",
  "&nbsp;", "&#169;", "&#x1F600;", "& b;", "AT&T;", "caf\u00e9 \u2713 \u232c",
  // Unicode spaces: JS \s would match these, Python re.ASCII would not; the table uses ASCII only.
  "{{\u00a0name\u00a0}}", "() =>\u2003{}", "() => {\u3000}", "<tbody>\u2028<tr>", "\u00a0Loading...",
  "onclick=\"\u00a0\"", "id=\"total_nodes\">\u20097", "{{ name\u200a}}",
];
const js = cases.map((c) => { const r = evaluateZp(c); return ZP_RULE_IDS.map((id) => r[id].violation_count).concat(r.utf8_bom_count, r.html_entity_count); });
const py = JSON.parse(execFileSync("python3", ["-I", "-c",
  "import sys,json;sys.path.insert(0,sys.argv[1]);import zp;cs=json.load(sys.stdin);" +
  "print(json.dumps([[zp.evaluate(c)[i]['violation_count'] for i in zp.RULE_IDS]+[zp.evaluate(c)['utf8_bom_count'],zp.evaluate(c)['html_entity_count']] for c in cs]))",
  path.join(root, "contracts")], { input: JSON.stringify(cases) }).toString());
cases.forEach((c, i) => assert.deepEqual(js[i], py[i], "parity: " + JSON.stringify(c)));

// Large adversarial inputs must stay linear (audit finding 1: 720 KB took 26 s before).
for (const text of ["function ".repeat(80000), "=>{" + " ".repeat(1000000), "<tbody".repeat(150000),
  "x".repeat(1000000) + "...", "{{" + " ".repeat(1000000), "id=".repeat(300000)]) {
  const t0 = performance.now();
  evaluateZp(text);
  const ms = performance.now() - t0;
  assert.ok(ms < 5000, `slow (${Math.round(ms)} ms) on ${JSON.stringify(text.slice(0, 12))}`);
}

console.log(`zp fixtures ${n} ok, parity cases ${cases.length} ok`);
