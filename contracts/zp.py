"""Zero-placeholder gate (ZP-01..06), Python side.

Reads the shared rule table contracts/zp-rules.json, the same file the Worker bundles,
so the signer, contracts/check.py and the Worker cannot drift. Fails closed: a missing
or malformed table raises instead of passing everything.
"""
import json
import re
from pathlib import Path

RULES_PATH = Path(__file__).with_name("zp-rules.json")
RULE_IDS = ("ZP-01", "ZP-02", "ZP-03", "ZP-04", "ZP-05", "ZP-06")


class ZpTableError(Exception):
    pass


def load_rules(path: Path = RULES_PATH):
    try:
        table = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ZpTableError(f"cannot read ZP rule table {path}: {exc}") from exc
    rules = table.get("rules") if isinstance(table, dict) else None
    if not isinstance(rules, list) or tuple(r.get("id") for r in rules) != RULE_IDS:
        raise ZpTableError("ZP rule table must list ZP-01..ZP-06 in order")
    compiled = []
    for r in rules:
        pats = r.get("patterns")
        if not isinstance(pats, list) or not pats:
            raise ZpTableError(f"{r['id']} has no patterns")
        allow = r.get("hint_allow")
        compiled.append((
            r["id"],
            [re.compile(p, re.ASCII) for p in pats],
            re.compile(allow, re.ASCII) if allow else None,
        ))
    return compiled


_RULES = None


def _rules():
    global _RULES
    if _RULES is None:
        _RULES = load_rules()
    return _RULES


HINT_LOOKBACK = 200  # bounded so the hint check stays linear on large inputs


def _segment_before(text: str, pos: int) -> str:
    lo = max(0, pos - HINT_LOOKBACK)
    start = max(text.rfind(c, lo, pos) for c in "\n\"'`>") + 1
    return text[max(start, lo):pos]


def evaluate(text: str) -> dict:
    """Return zp_checks shaped as gate-zp-macro: one result per rule plus the two counts."""
    if not isinstance(text, str):
        raise TypeError("ZP gate scans decoded text")
    out = {}
    for rule_id, pats, allow in _rules():
        hits = []
        for pat in pats:
            for m in pat.finditer(text):
                if allow is not None and allow.search(_segment_before(text, m.start())):
                    continue
                hits.append(m.group(0))
        out[rule_id] = {"rule_id": rule_id, "violation_count": len(hits), "passed": not hits, "first": hits[0] if hits else None}
    out["utf8_bom_count"] = out["ZP-05"]["violation_count"]
    out["html_entity_count"] = out["ZP-06"]["violation_count"]
    return out


def first_violation(text: str):
    """(rule_id, matched_text) of the first failing rule, or None when every rule passes."""
    res = evaluate(text)
    for rule_id in RULE_IDS:
        if not res[rule_id]["passed"]:
            return rule_id, res[rule_id]["first"]
    return None


def schema_checks(res: dict) -> dict:
    """Drop the diagnostic 'first' field so the result fits gate-zp-macro zp_checks exactly."""
    out = {k: {kk: vv for kk, vv in v.items() if kk != "first"} for k, v in res.items() if k in RULE_IDS}
    out["utf8_bom_count"] = res["utf8_bom_count"]
    out["html_entity_count"] = res["html_entity_count"]
    return out
