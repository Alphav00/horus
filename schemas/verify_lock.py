#!/usr/bin/env python3
"""Fail-closed verification guard for schemas/LOCK.json.

Usage:
  python3 schemas/verify_lock.py
  python3 schemas/verify_lock.py --skills-root /path/to/lighthouse-skills
  python3 schemas/verify_lock.py --require-external --skills-root /path/to/lighthouse-skills
  python3 schemas/verify_lock.py --self-test
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK_PATH = Path(__file__).resolve().parent / "LOCK.json"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_EXTERNAL_PATHS = (
    "agent-of-phi/assets/assignment.schema.json",
    "agent-ontology-graph/assets/graph.schema.json",
    "deterministic-code-review/assets/review.schema.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256_bytes(data: bytes) -> str:
    doc = json.loads(data.decode("utf-8"))
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_rel_path(rel: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(rel, str) or not rel:
        return ["path must be a non-empty string"]
    if rel.startswith("/") or rel.endswith("/") or "\\" in rel:
        errs.append(f"invalid path format: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        errs.append(f"unsafe path segment in {rel!r}")
    return errs


def verify_lock(
    lock_path: Path = DEFAULT_LOCK_PATH,
    repo_root: Path = REPO_ROOT,
    skills_root: Path | None = None,
    require_external: bool = False,
) -> list[str]:
    errors: list[str] = []
    try:
        raw_lock = lock_path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"cannot read lock file {lock_path}: {exc}"]

    if ("T" + "BD") in raw_lock:
        errors.append("lock file contains unresolved placeholder token")

    try:
        lock = json.loads(raw_lock)
    except ValueError as exc:
        return [f"invalid JSON in {lock_path}: {exc}"]

    if not isinstance(lock, dict):
        return ["lock root must be a JSON object"]

    for key in ("version", "repo", "contracts", "external_skill_schemas"):
        if key not in lock:
            errors.append(f"missing required top-level key: {key}")

    contracts = lock.get("contracts")
    if not isinstance(contracts, list) or not contracts:
        errors.append("contracts must be a non-empty list")
        contracts = []

    seen_contracts: set[str] = set()
    for idx, entry in enumerate(contracts):
        if not isinstance(entry, dict):
            errors.append(f"contracts[{idx}] must be an object")
            continue
        rel = entry.get("path")
        errors.extend(f"contracts[{idx}]: {e}" for e in validate_rel_path(rel))
        if isinstance(rel, str):
            if rel in seen_contracts:
                errors.append(f"contracts[{idx}]: duplicate path {rel!r}")
            seen_contracts.add(rel)

        expected_sha = entry.get("sha256")
        if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
            errors.append(f"contracts[{idx}] ({rel}): invalid sha256")
            continue

        expected_canon = entry.get("canonical_sha256")
        if expected_canon is not None and (
            not isinstance(expected_canon, str) or not HEX64_RE.match(expected_canon)
        ):
            errors.append(f"contracts[{idx}] ({rel}): invalid canonical_sha256")
            continue

        target = repo_root / rel
        if not target.is_file():
            errors.append(f"contracts[{idx}]: missing file {rel}")
            continue

        data = target.read_bytes()
        expected_bytes = entry.get("bytes")
        if expected_bytes is not None and len(data) != expected_bytes:
            errors.append(
                f"contracts[{idx}] ({rel}): byte size mismatch "
                f"(expected {expected_bytes}, got {len(data)})"
            )

        actual_sha = sha256_bytes(data)
        if actual_sha != expected_sha:
            errors.append(
                f"contracts[{idx}] ({rel}): sha256 mismatch "
                f"(expected {expected_sha}, got {actual_sha})"
            )

        if expected_canon is not None:
            try:
                actual_canon = canonical_sha256_bytes(data)
            except (UnicodeDecodeError, ValueError) as exc:
                errors.append(f"contracts[{idx}] ({rel}): invalid JSON ({exc})")
            else:
                if actual_canon != expected_canon:
                    errors.append(
                        f"contracts[{idx}] ({rel}): canonical_sha256 mismatch "
                        f"(expected {expected_canon}, got {actual_canon})"
                    )

    externals = lock.get("external_skill_schemas")
    if not isinstance(externals, list) or not externals:
        errors.append("external_skill_schemas must be a non-empty list")
        externals = []

    seen_external: set[str] = set()
    for idx, entry in enumerate(externals):
        if not isinstance(entry, dict):
            errors.append(f"external_skill_schemas[{idx}] must be an object")
            continue
        rel = entry.get("path")
        errors.extend(f"external_skill_schemas[{idx}]: {e}" for e in validate_rel_path(rel))
        if isinstance(rel, str):
            if rel in seen_external:
                errors.append(f"external_skill_schemas[{idx}]: duplicate path {rel!r}")
            seen_external.add(rel)

        expected_sha = entry.get("sha256")
        if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
            errors.append(f"external_skill_schemas[{idx}] ({rel}): invalid sha256")
            continue

        if skills_root is not None:
            target = skills_root / rel
            if not target.is_file():
                errors.append(f"external_skill_schemas[{idx}]: missing file {target}")
                continue
            actual_sha = sha256_bytes(target.read_bytes())
            if actual_sha != expected_sha:
                errors.append(
                    f"external_skill_schemas[{idx}] ({rel}): sha256 mismatch "
                    f"(expected {expected_sha}, got {actual_sha})"
                )

    for req in REQUIRED_EXTERNAL_PATHS:
        if req not in seen_external:
            errors.append(f"external_skill_schemas missing required path: {req}")

    if require_external and skills_root is None:
        errors.append("--require-external set without --skills-root or HORUS_SKILLS_ROOT")
    elif skills_root is not None and not skills_root.is_dir():
        errors.append(f"skills root directory does not exist: {skills_root}")

    return errors


def self_test() -> int:
    repo_errs = verify_lock()
    if repo_errs:
        print("FAIL repo lock check:", repo_errs)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        skills_dir = root / "skills"
        files = {
            "agent-of-phi/assets/assignment.schema.json": b'{"title":"assignment"}\n',
            "agent-ontology-graph/assets/graph.schema.json": b'{"title":"graph"}\n',
            "deterministic-code-review/assets/review.schema.json": b'{"title":"review"}\n',
        }
        ext_entries = []
        for rel, content in files.items():
            p = skills_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            ext_entries.append({"path": rel, "sha256": sha256_bytes(content), "scope": "test"})

        contract_rel = "contracts/sample.schema.json"
        contract_path = root / contract_rel
        contract_path.parent.mkdir(parents=True, exist_ok=True)
        contract_bytes = b'{"b": 1, "a": 2}\n'
        contract_path.write_bytes(contract_bytes)

        lock_data = {
            "version": "1.0",
            "repo": "Alphav00/horus",
            "contracts": [
                {
                    "path": contract_rel,
                    "bytes": len(contract_bytes),
                    "sha256": sha256_bytes(contract_bytes),
                    "canonical_sha256": canonical_sha256_bytes(contract_bytes),
                    "scope": "repo-contract",
                }
            ],
            "external_skill_schemas": ext_entries,
        }
        lock_file = root / "LOCK.json"
        lock_file.write_text(json.dumps(lock_data, indent=2), encoding="utf-8")

        # 1. Valid lock + valid skills root must pass
        errs = verify_lock(lock_file, root, skills_dir, require_external=True)
        if errs:
            print("FAIL valid temp lock:", errs)
            return 1

        # 2. Tampered external schema hash must fail closed
        tampered = skills_dir / "agent-of-phi/assets/assignment.schema.json"
        orig = tampered.read_bytes()
        tampered.write_bytes(orig + b" ")
        errs = verify_lock(lock_file, root, skills_dir, require_external=True)
        if not errs:
            print("FAIL tampered external schema was accepted")
            return 1
        tampered.write_bytes(orig)

        # 3. Missing external schema must fail closed
        tampered.unlink()
        errs = verify_lock(lock_file, root, skills_dir, require_external=True)
        if not errs:
            print("FAIL missing external schema was accepted")
            return 1
        tampered.write_bytes(orig)

        # 4. Tampered contract schema must fail closed
        contract_path.write_bytes(b'{"b": 1, "a": 3}\n')
        errs = verify_lock(lock_file, root, skills_dir, require_external=True)
        if not errs:
            print("FAIL tampered contract schema was accepted")
            return 1

    print("PASS schemas/verify_lock.py --self-test (4/4 scenarios passed)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Verify schemas/LOCK.json")
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK_PATH)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--skills-root", type=Path, default=None)
    parser.add_argument("--require-external", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    skills_root = args.skills_root
    if skills_root is None and os.environ.get("HORUS_SKILLS_ROOT"):
        skills_root = Path(os.environ["HORUS_SKILLS_ROOT"])

    errors = verify_lock(
        lock_path=args.lock,
        repo_root=args.repo_root,
        skills_root=skills_root,
        require_external=args.require_external,
    )
    if errors:
        for err in errors:
            print(f"FAIL {err}")
        return 1

    mode = "repo+external" if skills_root is not None else "repo+lockfile"
    print(f"OK   schemas/LOCK.json verified ({mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
