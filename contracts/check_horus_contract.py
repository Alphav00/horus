#!/usr/bin/env python3
"""Check the Horus Beacon Contract (horus.contract/v1) and its Markdown summary.

    python3 contracts/check_horus_contract.py [--contract P] [--root DIR]

Shape: contracts/horus-contract.v1.schema.json (Draft 2020-12; jsonschema is
required, a check that cannot run is a failure). Then the cross checks the
schema cannot express:

  - invariant ids unique and numbered INV-01.. without gaps
  - capability ids unique; each names a skill folder whose SKILL.md has the
    same name and cites horus.contract/v1; each cited invariant exists
  - every enforced_by is a capability or a known repo gate
  - chart keys decode to 32 bytes, are all forbidden on the drop path, and
    equal the keys pinned in skills/beacon-verify/scripts/verify.py
  - budget bands ordered, and equal to compact-handoff's bands
  - the summary exists, carries the contract's sha256_12, and names every
    invariant id and capability id
  - contract and summary pass the ZP-01..06 gate

Exit: 0 pass, 1 a finding, 2 usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "contracts" / "horus.contract.v1.json"
SCHEMA = ROOT / "contracts" / "horus-contract.v1.schema.json"
REPO_GATES = {"review", "zp", "check_schema_lock"}


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_12(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:12]


def check(contract_path: Path, root: Path) -> list[str]:
    findings: list[str] = []
    raw = contract_path.read_bytes()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return [f"contract is not UTF-8 JSON: {type(exc).__name__}"]
    try:
        import jsonschema
    except ImportError:
        return ["jsonschema is not installed; the shape check cannot run"]
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for err in sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path)):
        findings.append(f"schema: {'/'.join(map(str, err.path)) or '(root)'}: {err.message[:200]}")
    if findings:
        return findings

    inv_ids = [i["id"] for i in doc["invariants"]]
    if inv_ids != [f"INV-{n:02d}" for n in range(1, len(inv_ids) + 1)]:
        findings.append("invariant ids must be INV-01.. in order with no gaps or repeats")
    caps = {c["id"]: c for c in doc["capabilities"]}
    if len(caps) != len(doc["capabilities"]):
        findings.append("capability ids repeat")
    for inv in doc["invariants"]:
        for who in inv["enforced_by"]:
            if who not in caps and who not in REPO_GATES:
                findings.append(f"{inv['id']}: enforced_by {who!r} is not a capability or known gate")
    for cid, cap in caps.items():
        skill_md = root / cap["skill"] / "SKILL.md"
        if not skill_md.is_file():
            findings.append(f"{cid}: {cap['skill']}/SKILL.md missing")
        else:
            text = skill_md.read_text(encoding="utf-8")
            m = re.search(r"^name:\s*(\S+)\s*$", text, re.M)
            if not m or m.group(1) != cid:
                findings.append(f"{cid}: SKILL.md name does not match the capability id")
            if "horus.contract/v1" not in text:
                findings.append(f"{cid}: SKILL.md does not cite horus.contract/v1")
        for ref in cap["invariants"]:
            if ref not in inv_ids:
                findings.append(f"{cid}: cites unknown invariant {ref}")

    keys = doc["keys"]
    chart = {k["id"]: k["public_b64u"] for k in keys["chart"]}
    for kid, pub in chart.items():
        if len(base64.urlsafe_b64decode(pub + "=")) != 32:
            findings.append(f"key {kid} is not 32 bytes")
        if kid not in keys["forbidden_on_drop_path"]:
            findings.append(f"chart key {kid} is not forbidden on the drop path")
    verify_py = root / "skills" / "beacon-verify" / "scripts" / "verify.py"
    if verify_py.is_file() and "beacon-verify" in caps:
        if _load_module(verify_py, "_bv").PINNED_KEYS != chart:
            findings.append("beacon-verify PINNED_KEYS differ from keys.chart")

    b = doc["handoff_budget"]
    if not b["green_below"] < b["yellow_below"] <= b["ceiling"]:
        findings.append("handoff_budget bands out of order")
    handoff_py = root / "skills" / "compact-handoff" / "scripts" / "handoff.py"
    if handoff_py.is_file() and "compact-handoff" in caps:
        bands = dict((name, lim) for lim, name in _load_module(handoff_py, "_ch").BANDS)
        if (bands.get("GREEN"), bands.get("YELLOW_EARLY"), bands.get("YELLOW_CRITICAL")) != (
                b["green_below"], b["yellow_below"], b["ceiling"] + 1):
            findings.append("compact-handoff BANDS differ from handoff_budget")

    summary = contract_path.parent / doc["summary"]
    if not summary.is_file():
        findings.append(f"summary {doc['summary']} missing")
        return findings
    md = summary.read_text(encoding="utf-8")
    if sha256_12(raw) not in md:
        findings.append(f"summary does not carry the contract sha256_12 {sha256_12(raw)}")
    for name in inv_ids + list(caps):
        if name not in md:
            findings.append(f"summary does not name {name}")
    if not any(d["status"] == "primary_summary" and d["doc"] == doc["summary"] for d in doc["dialects"]):
        findings.append("no dialect is the primary_summary pointing at the summary")

    zp_path = root / "contracts" / "zp.py"
    if not zp_path.is_file():
        findings.append("ZP gate contracts/zp.py missing; hygiene check cannot run")
    else:
        zp = _load_module(zp_path, "_zp")
        for label, text in (("contract", raw.decode("utf-8")), ("summary", md)):
            hit = zp.first_violation(text)
            if hit:
                findings.append(f"{label} fails {hit[0]}: {hit[1]!r}")
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check horus.contract/v1")
    ap.add_argument("--contract", type=Path, default=CONTRACT)
    ap.add_argument("--root", type=Path, default=ROOT)
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if not args.contract.is_file():
        print(f"no such contract: {args.contract}", file=sys.stderr)
        return 2
    findings = check(args.contract, args.root)
    raw = args.contract.read_bytes()
    print(json.dumps({"ok": not findings, "findings": findings, "bytes": len(raw),
                      "sha256_12": sha256_12(raw)}, sort_keys=True))
    return 0 if not findings else 1


if __name__ == "__main__":
    sys.exit(main())
