#!/usr/bin/env python3
r"""Validate SilasVanceAnswerSet documents against contracts/silas-vance-answers.schema.json.

Usage:
  python3 contracts/check.py FILE [FILE ...]   validate documents; exit 0 only if all pass
  python3 contracts/check.py --self-test        every examples/valid file passes, every
                                                examples/invalid file fails; prints the
                                                schema's canonical sha256
Needs: jsonschema (Draft 2020-12). JSON Schema cannot say "question_id is unique across
answers", so this script checks that too. JSON Schema patterns are ECMA-262 regexes;
Python's re lets a trailing $ match before a final newline and uses another \s set
(it counts \x1c-\x1f and \x85, ECMA counts \ufeff), so "pattern" is checked through
ecma_regex(), which handles the constructs this schema uses.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import zp  # shared ZP-01..06 table, see zp-rules.json
from jsonschema import Draft202012Validator, ValidationError, validators

HERE = Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "silas-vance-answers.schema.json"


ECMA_WHITESPACE = "\t\n\x0b\x0c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"


def ecma_regex(pattern: str):
    """Python regex for the ECMA-262 constructs this schema uses."""
    out = pattern.replace("[\\s\\S]", "(?s:.)")
    out = out.replace("\\s", f"[{ECMA_WHITESPACE}]").replace("\\S", f"[^{ECMA_WHITESPACE}]")
    if out.endswith("$") and not out.endswith("\\$"):
        out = out[:-1] + "\\Z"
    return re.compile(out)


def _ecma_pattern(validator, pattern, instance, schema):
    if not validator.is_type(instance, "string"):
        return
    if not ecma_regex(pattern).search(instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


StrictValidator = validators.extend(Draft202012Validator, {"pattern": _ecma_pattern})


def load_schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def canonical_sha256(schema: dict) -> str:
    """Hash of the schema as sorted, compact JSON (same recipe as the Thinking Toggle tests)."""
    text = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def errors_for(doc, validator) -> list:
    errors = [
        f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    answers = doc.get("answers") if isinstance(doc, dict) else None
    if isinstance(answers, list):
        seen = set()
        for i, answer in enumerate(answers):
            qid = answer.get("question_id") if isinstance(answer, dict) else None
            if isinstance(qid, str):
                if qid in seen:
                    errors.append(f"answers/{i}/question_id: duplicate question_id {qid!r}")
                seen.add(qid)
    return errors


def check_file(path: Path, validator) -> list:
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, ValueError) as exc:
        return [f"cannot read JSON: {exc}"]
    zp_errors = [
        f"(file): {rule_id} failed, {res['violation_count']} hit(s), first {res['first']!r}"
        for rule_id, res in ((r, zp.evaluate(text)[r]) for r in zp.RULE_IDS) if not res["passed"]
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
    valid = sorted((HERE / "examples" / "valid").glob("*.json"))
    invalid = sorted((HERE / "examples" / "invalid").glob("*.json"))
    if not valid or not invalid:
        print("FAIL no example files found")
        return 1
    for path in valid:
        errs = check_file(path, validator)
        print(f"{'PASS' if not errs else 'FAIL'} valid/{path.name}" + (f" -> {errs}" if errs else ""))
        failures += bool(errs)
    for path in invalid:
        errs = check_file(path, validator)
        print(f"{'PASS' if errs else 'FAIL'} invalid/{path.name} rejected" + (f": {errs[0]}" if errs else " (was accepted)"))
        failures += not errs
    print(f"schema canonical sha256 {canonical_sha256(validator.schema)}")
    print(f"{len(valid) + len(invalid) - failures}/{len(valid) + len(invalid)} examples behaved as expected")
    return 1 if failures else 0


def main(argv) -> int:
    validator = StrictValidator(load_schema())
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
