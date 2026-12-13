#!/usr/bin/env python3
r"""Validate Stigmergic Network, Context Cluster Calcification, and Latency Metrics documents.

Usage:
  python3 contracts/check_stigmergic.py --self-test
  python3 contracts/check_stigmergic.py --schema <name> FILE [FILE ...]

Needs: jsonschema (Draft 2020-12).
"""
import argparse
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

import check as base_check
import zp

HERE = Path(__file__).resolve().parent
StrictValidator = base_check.StrictValidator

SCHEMAS = {
    "stigmergic-network": HERE / "stigmergic-network.schema.json",
    "context-cluster": HERE / "context-cluster.schema.json",
    "latency-metrics": HERE / "latency-metrics.schema.json",
}


def load_schema(name: str) -> dict:
    schema = json.loads(SCHEMAS[name].read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def extra_errors(name: str, doc) -> list[str]:
    if not isinstance(doc, dict):
        return []
    errs: list[str] = []
    if name == "stigmergic-network":
        if doc.get("payload_sha256") and doc.get("sha256_12"):
            if doc["payload_sha256"][:12] != doc["sha256_12"]:
                errs.append("sha256_12: must match first 12 hex chars of payload_sha256")
        if doc.get("action") == "RETRACT" and doc.get("state") != "RETRACTED":
            errs.append("state: RETRACT action requires state == 'RETRACTED'")
        if doc.get("state") in {"FR", "HEAVE_TO", "RETRACTED"} and not doc.get("fail_closed"):
            errs.append("fail_closed: must be true when state is FR, HEAVE_TO, or RETRACTED")
    elif name == "context-cluster":
        a_sha = doc.get("artifact_sha256", "")
        a_path = doc.get("artifact_path", "")
        m_sha = doc.get("manifest_sha256", "")
        m_path = doc.get("manifest_path", "")
        if a_sha and a_path and a_path != f"/v1/artifacts/{a_sha}.json":
            errs.append("artifact_path: must embed artifact_sha256")
        if m_sha and m_path and m_path != f"/v1/manifests/{m_sha}":
            errs.append("manifest_path: must embed manifest_sha256")
        if a_sha and doc.get("sha256_12") != a_sha[:12]:
            errs.append("sha256_12: must match first 12 hex chars of artifact_sha256")
        nodes = doc.get("nodes")
        if isinstance(nodes, list):
            seen = set()
            for i, node in enumerate(nodes):
                if not isinstance(node, dict):
                    continue
                nid = node.get("node_id")
                if nid in seen:
                    errs.append(f"nodes/{i}/node_id: duplicate node_id {nid!r}")
                seen.add(nid)
                if node.get("sha256", "")[:12] != node.get("sha256_12"):
                    errs.append(f"nodes/{i}/sha256_12: must match first 12 hex chars of node sha256")
    elif name == "latency-metrics":
        flows = doc.get("flows")
        if isinstance(flows, list):
            seen = set()
            for i, flow in enumerate(flows):
                if not isinstance(flow, dict):
                    continue
                fid = flow.get("flow_id")
                if fid in seen:
                    errs.append(f"flows/{i}/flow_id: duplicate flow_id {fid!r}")
                seen.add(fid)
    return errs


def check_file(name: str, path: Path, validator) -> list[str]:
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, ValueError) as exc:
        return [f"cannot read JSON: {exc}"]
    zp_res = zp.evaluate(text)
    zp_errors = [
        f"(file): {r} failed, {zp_res[r]['violation_count']} hit(s), first {zp_res[r]['first']!r}"
        for r in zp.RULE_IDS if not zp_res[r]["passed"]
    ]
    if zp_errors:
        return zp_errors
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return [f"cannot read JSON: {exc}"]
    errs = [
        f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    errs.extend(extra_errors(name, doc))
    return errs


def self_test() -> int:
    failures = 0
    total = 0
    for name in SCHEMAS:
        validator = StrictValidator(load_schema(name))
        ex_dir = HERE / "examples" / name
        valid = sorted((ex_dir / "valid").glob("*.json"))
        invalid = sorted((ex_dir / "invalid").glob("*.json"))
        if not valid or not invalid:
            print(f"FAIL {name}: missing valid or invalid examples")
            failures += 1
            continue
        for path in valid:
            total += 1
            errs = check_file(name, path, validator)
            print(f"{'PASS' if not errs else 'FAIL'} {name}/valid/{path.name}" + (f" -> {errs}" if errs else ""))
            failures += bool(errs)
        for path in invalid:
            total += 1
            errs = check_file(name, path, validator)
            print(f"{'PASS' if errs else 'FAIL'} {name}/invalid/{path.name} rejected" + (f": {errs[0]}" if errs else " (was accepted)"))
            failures += not errs
    print(f"{total - failures}/{total} examples behaved as expected")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="check_stigmergic.py")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--schema", choices=list(SCHEMAS.keys()))
    parser.add_argument("files", nargs="*")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.schema or not args.files:
        parser.print_help()
        return 2
    validator = StrictValidator(load_schema(args.schema))
    bad = 0
    for f in args.files:
        errs = check_file(args.schema, Path(f), validator)
        print(f"{'OK  ' if not errs else 'FAIL'} {f}")
        for err in errs:
            print(f"     {err}")
        bad += bool(errs)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
