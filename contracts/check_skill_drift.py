#!/usr/bin/env python3
"""Skill mirror drift guard: skills/ must match the external package record.

The five lighthouse skills are built outside this repo and mirrored under
skills/ so CI can run their suites.  skills/LOCK.json records, for each
mirrored file, its path under the skill folder, its byte count and its byte
sha256.  Each skill also names the sha256 of the external manifest that listed
its files, in the package's dist/manifests/ folder.

Usage:
  python3 contracts/check_skill_drift.py                        check skills/LOCK.json
  python3 contracts/check_skill_drift.py --lock P               check another lock
  python3 contracts/check_skill_drift.py --package DIR          also check DIR against the lock
  python3 contracts/check_skill_drift.py --package DIR --write  rewrite the lock from DIR

CI runs the first form.  A changed, added or deleted file under skills/<name>/
fails unless skills/LOCK.json changes in the same commit.

The external package is not in this repo, so CI cannot see a newer package by
itself.  Run the --package form where the package is checked out: it fails when
the package, its dist manifests and the lock disagree.  --write refreshes the
lock, and it runs only when the package files match their own manifests.

Exit: 0 pass, 1 a finding, 2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK = ROOT / "skills" / "LOCK.json"
SKILLS = (
    "dns-stigmergy",
    "agent-of-phi",
    "golden-ratio-context",
    "agent-ontology-graph",
    "deterministic-code-review",
)
# Same skip rules as the external build: no caches, no archives.
SKIP_DIRS = {"__pycache__", ".git", "dist"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".zip"}
HEX = set("0123456789abcdef")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX


def rel_path(value: object, where: str) -> str:
    """A safe relative path, or ValueError."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{where}: path must be a non-empty string")
    if "\\" in value:
        raise ValueError(f"{where}: path must use '/' as the separator")
    pure = PurePosixPath(value)
    if pure.is_absolute():
        raise ValueError(f"{where}: path must be relative")
    if not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise ValueError(f"{where}: path must have no empty, '.' or '..' segment")
    return pure.as_posix()


def folder_files(folder: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(folder)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix in SKIP_SUFFIXES:
            continue
        found[rel.as_posix()] = path
    return found


def tree_map(folder: Path) -> dict[str, tuple[int, str]]:
    return {rel: (path.stat().st_size, sha256_file(path)) for rel, path in folder_files(folder).items()}


def fail(message: str) -> None:
    raise SystemExit(f"FAIL {message}")


def shown_path(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def load_lock(path: Path) -> dict[str, dict]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail(f"lock unreadable: {exc}")
    except ValueError as exc:
        fail(f"lock is not JSON: {exc}")
    if not isinstance(doc, dict):
        fail("lock must be a JSON object")
    if doc.get("schema_version") != 1:
        fail("lock schema_version must be 1")
    entries = doc.get("skills")
    if not isinstance(entries, list) or not entries:
        fail("lock has no 'skills' list")
    out: dict[str, dict] = {}
    for i, entry in enumerate(entries):
        where = f"skills[{i}]"
        if not isinstance(entry, dict) or set(entry) != {"name", "manifest", "files"}:
            fail(f"{where}: wants exactly name, manifest and files")
        name = entry["name"]
        if name not in SKILLS:
            fail(f"{where}.name: {name!r} is not one of the five mirrored skills")
        if name in out:
            fail(f"{where}.name: {name} is listed twice")
        if not is_hex64(entry["manifest"]):
            fail(f"{where}.manifest: wants 64 lowercase hex characters")
        files = entry["files"]
        if not isinstance(files, list) or not files:
            fail(f"{where}.files: wants a non-empty list")
        locked: dict[str, tuple[int, str]] = {}
        for j, item in enumerate(files):
            spot = f"{where}.files[{j}]"
            if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
                fail(f"{spot}: wants exactly path, bytes and sha256")
            try:
                rel = rel_path(item["path"], spot)
            except ValueError as exc:
                fail(str(exc))
            if rel in locked:
                fail(f"{spot}.path: {rel} is listed twice")
            size = item["bytes"]
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                fail(f"{spot}.bytes: wants a non-negative integer")
            if not is_hex64(item["sha256"]):
                fail(f"{spot}.sha256: wants 64 lowercase hex characters")
            locked[rel] = (size, item["sha256"])
        out[name] = {"manifest": entry["manifest"], "files": locked}
    missing = [name for name in SKILLS if name not in out]
    if missing:
        fail(f"lock is missing: {', '.join(missing)}")
    return out


def diff_maps(
    got: dict[str, tuple[int, str]],
    want: dict[str, tuple[int, str]],
    label: str,
    got_name: str,
    want_name: str,
) -> list[str]:
    failures: list[str] = []
    for rel in sorted(set(got) | set(want)):
        if rel not in want:
            failures.append(f"{label}{rel}: not in {want_name}")
        elif rel not in got:
            failures.append(f"{label}{rel}: not in {got_name}")
        elif got[rel][0] != want[rel][0]:
            failures.append(
                f"{label}{rel}: {got_name} says {got[rel][0]} bytes, {want_name} says {want[rel][0]}"
            )
        elif got[rel][1] != want[rel][1]:
            failures.append(
                f"{label}{rel}: {got_name} sha256 is {got[rel][1]}, {want_name} says {want[rel][1]}"
            )
    return failures


def package_manifests(package: Path) -> tuple[dict[str, dict], list[str]]:
    """Read dist/skills.json and each skill's content-addressed manifest."""
    failures: list[str] = []
    found: dict[str, dict] = {}
    index_path = package / "dist" / "skills.json"
    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except OSError as exc:
        return {}, [f"package index unreadable: {exc}"]
    except ValueError as exc:
        return {}, [f"package index is not JSON: {exc}"]
    entries = index.get("skills") if isinstance(index, dict) else None
    if not isinstance(entries, list):
        return {}, ["package index has no 'skills' list"]
    by_name: dict[str, dict] = {}
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            by_name[item["name"]] = item
    for name in SKILLS:
        folder = package / name
        if not folder.is_dir():
            failures.append(f"package/{name}/: folder is missing")
            continue
        item = by_name.get(name)
        if item is None:
            failures.append(f"package/{name}: no entry in dist/skills.json")
            continue
        url = item.get("manifest")
        manifest_sha = PurePosixPath(url).name if isinstance(url, str) else ""
        if not is_hex64(manifest_sha):
            failures.append(f"package/{name}: manifest URL does not end in a sha256")
            continue
        manifest_path = package / "dist" / "manifests" / manifest_sha
        try:
            raw = manifest_path.read_bytes()
        except OSError as exc:
            failures.append(f"package/{name}: manifest unreadable: {exc}")
            continue
        if sha256_bytes(raw) != manifest_sha:
            failures.append(f"package/{name}: manifest bytes do not hash to {manifest_sha}")
            continue
        try:
            manifest = json.loads(raw)
        except ValueError as exc:
            failures.append(f"package/{name}: manifest is not JSON: {exc}")
            continue
        if not isinstance(manifest, dict) or manifest.get("skill") != name:
            failures.append(f"package/{name}: manifest 'skill' is not {name!r}")
            continue
        files = manifest.get("files")
        if not isinstance(files, list) or not files:
            failures.append(f"package/{name}: manifest has no file list")
            continue
        listed: dict[str, tuple[int, str]] = {}
        prefix = name + "/"
        for j, item2 in enumerate(files):
            spot = f"package/{name}: files[{j}]"
            if not isinstance(item2, dict):
                failures.append(f"{spot}: wants an object")
                continue
            raw_name = item2.get("path")
            if not isinstance(raw_name, str) or not raw_name.startswith(prefix):
                failures.append(f"{spot}.path: must start with {prefix!r}")
                continue
            try:
                rel = rel_path(raw_name[len(prefix):], spot)
            except ValueError as exc:
                failures.append(str(exc))
                continue
            size = item2.get("bytes")
            digest = item2.get("sha256")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                failures.append(f"{spot}.bytes: wants a non-negative integer")
                continue
            if not is_hex64(digest):
                failures.append(f"{spot}.sha256: wants 64 lowercase hex characters")
                continue
            listed[rel] = (size, digest)
        if not listed:
            failures.append(f"package/{name}: manifest lists no usable file")
            continue
        found[name] = {"manifest": manifest_sha, "files": listed}
    return found, failures


def check(lock_path: Path, package: Path | None) -> int:
    locked = load_lock(lock_path)
    failures: list[str] = []
    total = 0
    for name in SKILLS:
        folder = ROOT / "skills" / name
        if not folder.is_dir():
            failures.append(f"skills/{name}/: folder is missing")
            continue
        total += len(locked[name]["files"])
        failures += diff_maps(tree_map(folder), locked[name]["files"], f"skills/{name}/", "tree", "lock")
    if package is not None:
        built, problems = package_manifests(package)
        failures += problems
        for name in SKILLS:
            if name not in built:
                continue
            if built[name]["manifest"] != locked[name]["manifest"]:
                failures.append(
                    f"package/{name}: manifest is {built[name]['manifest']}, lock says "
                    f"{locked[name]['manifest']} (the package changed; rerun --write)"
                )
            failures += diff_maps(
                built[name]["files"], locked[name]["files"], f"manifest/{name}/", "manifest", "lock"
            )
            failures += diff_maps(
                tree_map(package / name),
                built[name]["files"],
                f"package/{name}/",
                "package",
                "manifest",
            )
    for line in failures:
        print(f"FAIL {line}")
    if failures:
        print(f"{len(failures)} skill-drift finding(s)")
        return 1
    note = f"; package {package} is the same" if package is not None else ""
    print(f"OK {len(SKILLS)} skills, {total} files match {shown_path(lock_path)}{note}")
    return 0


def write(package: Path, lock_path: Path) -> int:
    built, failures = package_manifests(package)
    for name in SKILLS:
        if name in built:
            failures += diff_maps(
                tree_map(package / name),
                built[name]["files"],
                f"package/{name}/",
                "package",
                "manifest",
            )
    if failures:
        for line in failures:
            print(f"FAIL {line}")
        print(f"{len(failures)} finding(s); lock not written")
        return 1
    doc = {
        "schema_version": 1,
        "source": "lighthouse-skills",
        "scope": (
            "Every file of the five mirrored lighthouse skills. sha256 is over the file bytes. "
            "Each manifest value is the sha256 of the external dist/manifests file that lists "
            "the skill."
        ),
        "skills": [
            {
                "name": name,
                "manifest": built[name]["manifest"],
                "files": [
                    {"path": rel, "bytes": size, "sha256": digest}
                    for rel, (size, digest) in sorted(built[name]["files"].items())
                ],
            }
            for name in SKILLS
        ],
    }
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    count = sum(len(built[name]["files"]) for name in SKILLS)
    print(f"wrote {shown_path(lock_path)}: {len(SKILLS)} skills, {count} files")
    print("Run the guard without --write to check skills/ against the new lock.")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="check_skill_drift.py",
        description="Fail when skills/ drifts from skills/LOCK.json or the external package.",
    )
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK, help="lock file (default: skills/LOCK.json)")
    parser.add_argument("--package", type=Path, help="external lighthouse-skills package folder")
    parser.add_argument("--write", action="store_true", help="rewrite the lock from --package")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.write and args.package is None:
        print("check_skill_drift.py: --write needs --package DIR", file=sys.stderr)
        return 2
    if args.write:
        return write(args.package, args.lock)
    return check(args.lock, args.package)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
