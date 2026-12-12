#!/usr/bin/env python3
r"""Validate HorusApprovalHandshake documents against contracts/approval-handshake.schema.json.

Usage:
  python3 contracts/check_handshake.py FILE [FILE ...]
  python3 contracts/check_handshake.py --self-test
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

import check as base_check
import zp

HERE = Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "approval-handshake.schema.json"
EXAMPLES_DIR = HERE / "examples" / "handshake"


def load_schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def errors_for(doc, validator) -> list:
    errors = [
        f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    if isinstance(doc, dict):
        state = doc.get("state")
        decision = doc.get("decision")
        if state in ("APPROVED", "DENIED") and isinstance(decision, dict):
            if decision.get("decision") != state:
                errors.append(f"decision/decision: {decision.get('decision')!r} must match state {state!r}")
        created = doc.get("created_at")
        expires = doc.get("expires_at")
        if isinstance(created, int) and isinstance(expires, int) and expires <= created:
            errors.append("expires_at: must be greater than created_at")
    return errors


def check_file(path: Path, validator) -> list:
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
    return errors_for(doc, validator)


def self_test(validator) -> int:
    failures = 0
    valid = sorted((EXAMPLES_DIR / "valid").glob("*.json"))
    invalid = sorted((EXAMPLES_DIR / "invalid").glob("*.json"))
    if not valid or not invalid:
        print("FAIL no handshake example files found")
        return 1
    for path in valid:
        errs = check_file(path, validator)
        print(f"{'PASS' if not errs else 'FAIL'} handshake/valid/{path.name}" + (f" -> {errs}" if errs else ""))
        failures += bool(errs)
    for path in invalid:
        errs = check_file(path, validator)
        print(f"{'PASS' if errs else 'FAIL'} handshake/invalid/{path.name} rejected" + (f": {errs[0]}" if errs else " (was accepted)"))
        failures += not errs
    print(f"handshake schema canonical sha256 {base_check.canonical_sha256(validator.schema)}")
    print(f"{len(valid) + len(invalid) - failures}/{len(valid) + len(invalid)} handshake examples behaved as expected")
    return 1 if failures else 0


def main(argv) -> int:
    validator = base_check.StrictValidator(load_schema())
    if argv == ["--self-test"]:
        return self_test(validator)
    if not argv:
        print(__doc__)
        return 2
    bad = 0
    for name in argv:
        errs = check_file(Path(name), validator)
        print(f"{'OK  ' if not errs else 'FAIL'} {name}")
        for err in errs:
            print(f"     {err}")
        bad += bool(errs)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
