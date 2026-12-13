#!/usr/bin/env python3
"""Schema lock guard: every JSON Schema in this repo keeps a pinned sha256.

Usage:
  python3 contracts/check_schema_lock.py            check schemas/LOCK.json
  python3 contracts/check_schema_lock.py --lock P   check another lock file

The lock is a JSON file with one entry per schema:

  {"schema_version": 1, "scope": "...", "locked": [
    {"path": "contracts/silas-vance-answers.schema.json", "sha256": "<64 hex>"}
  ]}

The guard fails closed. It fails when the lock is missing or malformed, when a
locked path is absolute or leaves the repo, when a locked file is missing, when
a hash differs, when a path appears twice, and when a schema file in the repo
has no lock entry.

The sha256 is over the file bytes, the same way a skill manifest hashes a file.
A reformat or a key reorder is a change, and the guard reports it.

Exit: 0 pass, 1 a finding, 2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK = ROOT / "schemas" / "LOCK.json"
SCHEMA_GLOB = "*.schema.json"
HEX = set("0123456789abcdef")


def file_sha256(path: Path) -> str:
    """Hash of the file bytes, the same recipe as the skill manifests."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def repo_path(raw: object) -> Path:
    """Absolute path for a lock entry. Raise ValueError if it leaves the repo."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("path must be a non-empty string")
    if "\\" in raw:
        raise ValueError("path must use '/' as the separator")
    pure = PurePosixPath(raw)
    if pure.is_absolute():
        raise ValueError("path must be relative")
    if not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise ValueError("path must have no empty, '.' or '..' segment")
    return ROOT.joinpath(*pure.parts)


def load_lock(path: Path) -> list[tuple[str, str]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"FAIL lock unreadable: {exc}")
    except ValueError as exc:
        raise SystemExit(f"FAIL lock is not JSON: {exc}")
    entries = doc.get("locked") if isinstance(doc, dict) else None
    if not isinstance(entries, list) or not entries:
        raise SystemExit("FAIL lock has no 'locked' list")
    out: list[tuple[str, str]] = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"}:
            raise SystemExit(f"FAIL locked[{i}]: wants exactly path and sha256")
        digest = entry["sha256"]
        if not isinstance(digest, str) or len(digest) != 64 or not set(digest) <= HEX:
            raise SystemExit(f"FAIL locked[{i}].sha256: wants 64 lowercase hex characters")
        out.append((entry["path"], digest))
    return out


def check(lock_path: Path) -> int:
    entries = load_lock(lock_path)
    failures: list[str] = []
    seen: dict[str, str] = {}
    for raw, digest in entries:
        try:
            path = repo_path(raw)
        except ValueError as exc:
            failures.append(f"{raw!r}: {exc}")
            continue
        if raw in seen:
            failures.append(f"{raw}: listed twice")
            continue
        seen[raw] = digest
        if not path.is_file():
            failures.append(f"{raw}: file is missing")
            continue
        actual = file_sha256(path)
        if actual != digest:
            failures.append(f"{raw}: sha256 is {actual}, lock says {digest}")
    for path in sorted(ROOT.rglob(SCHEMA_GLOB)):
        rel = path.relative_to(ROOT).as_posix()
        if rel.split("/")[0] == ".git":
            continue
        if rel not in seen:
            failures.append(f"{rel}: no lock entry")
    for line in failures:
        print(f"FAIL {line}")
    if failures:
        print(f"{len(failures)} schema-lock finding(s)")
        return 1
    print(f"OK {len(seen)} schema(s) locked")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="check_schema_lock.py",
        description="Fail when a JSON Schema is missing from schemas/LOCK.json or its sha256 changed.",
    )
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK, help="lock file (default: schemas/LOCK.json)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    return check(args.lock)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
