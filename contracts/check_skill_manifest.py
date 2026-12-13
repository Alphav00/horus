#!/usr/bin/env python3
r"""Validate HorusSkillManifest documents against contracts/skill-manifest.schema.json.

Usage:
  python3 contracts/check_skill_manifest.py FILE [FILE ...]   validate; exit 0 only if all pass
  python3 contracts/check_skill_manifest.py --self-test        every valid example passes,
                                                               every invalid example fails
Needs: jsonschema (Draft 2020-12).

JSON Schema cannot say "the files add up to at most 64 MiB", and uniqueItems cannot see two
entries that name the same path with different bytes, so this script checks both.

This checks the manifest only. Before install the client must also check the downloaded zip
against it: every listed path appears exactly once, with the promised byte count and sha256,
no extra file appears, no path is unsafe, and the archive has at most 2048 entries. The
lattice-edge verifier (SkillManifestVerifier) does that check before any write.
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

import check as base_check

HERE = Path(__file__).resolve().parent
SCHEMA_PATH = HERE / "skill-manifest.schema.json"
EXAMPLES_DIR = HERE / "examples" / "skill-manifest"
MAX_TOTAL_BYTES = 64 * 1024 * 1024
StrictValidator = base_check.StrictValidator


def load_schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def errors_for(doc, validator) -> list:
    errors = [
        f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    files = doc.get("files") if isinstance(doc, dict) else None
    if isinstance(files, list):
        seen = set()
        total = 0
        for i, entry in enumerate(files):
            if not isinstance(entry, dict):
                continue
            path = entry.get("path")
            if isinstance(path, str):
                if path in seen:
                    errors.append(f"files/{i}/path: duplicate path {path!r}")
                seen.add(path)
            count = entry.get("bytes")
            if isinstance(count, int) and not isinstance(count, bool):
                total += count
        if total > MAX_TOTAL_BYTES:
            errors.append(f"files: total bytes {total} exceed {MAX_TOTAL_BYTES}")
    return errors


def check_file(path: Path, validator) -> list:
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, ValueError) as exc:
        return [f"cannot read JSON: {exc}"]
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
        print("FAIL no skill-manifest example files found")
        return 1
    for path in valid:
        errs = check_file(path, validator)
        print(f"{'PASS' if not errs else 'FAIL'} valid/{path.name}" + (f" -> {errs}" if errs else ""))
        failures += bool(errs)
    for path in invalid:
        errs = check_file(path, validator)
        print(f"{'PASS' if errs else 'FAIL'} invalid/{path.name} rejected" + (f": {errs[0]}" if errs else " (was accepted)"))
        failures += not errs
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
