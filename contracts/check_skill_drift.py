#!/usr/bin/env python3
"""Skill mirror drift guard: skills/ must match the pinned upstream package.

The five lighthouse skills are built outside this repo and mirrored under
skills/ so CI can run their suites.  The package tree is not in this repo.  Its
release record is copied here by an explicit refresh, under skills/upstream/:

  skills/upstream/skills.json       byte copy of the package dist/skills.json
  skills/upstream/manifests/<sha>   byte copies of the five dist manifests

skills/LOCK.json names the sha256 of the upstream index, each skill's manifest
sha256, and each file's byte count and sha256.  CI checks four things without
the package tree:

  1. the upstream index bytes hash to the lock's upstream_index;
  2. each upstream manifest bytes hash to its file name;
  3. each manifest file list matches the lock;
  4. every file under skills/<name>/ matches the lock.

So an edited, added, missing or extra mirror file fails.  So does a mirror that
lags the pinned upstream release, and the message names the skill and file.

Usage:
  python3 contracts/check_skill_drift.py                          check the repo
  python3 contracts/check_skill_drift.py --root DIR               check another tree
  python3 contracts/check_skill_drift.py --package DIR            compare the real package
  python3 contracts/check_skill_drift.py --package DIR --write    refresh the pinned record

--package DIR compares a checked-out package against the pinned record.  Use it
in the release step: it fails when the package is newer.  --write copies the
package index and manifests into skills/upstream/ and rewrites the lock.  It
refuses to write when a package file does not match its own manifest.

A new package release is visible to CI only after --write refreshes the pinned
record.  The refresh procedure is in skills/upstream/README.md.

Exit: 0 pass, 1 a finding, 2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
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


def shown_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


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


def manifest_files(manifest: object, name: str, label: str) -> tuple[dict[str, tuple[int, str]], list[str]]:
    """File map from one upstream manifest, or findings."""
    if not isinstance(manifest, dict):
        return {}, [f"{label}: manifest must be a JSON object"]
    failures: list[str] = []
    if manifest.get("skill") != name:
        failures.append(f"{label}: 'skill' is not {name!r}")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return {}, failures + [f"{label}: no 'files' list"]
    out: dict[str, tuple[int, str]] = {}
    prefix = name + "/"
    for i, item in enumerate(files):
        spot = f"{label}: files[{i}]"
        if not isinstance(item, dict):
            failures.append(f"{spot}: wants an object")
            continue
        raw = item.get("path")
        if not isinstance(raw, str) or not raw.startswith(prefix):
            failures.append(f"{spot}.path: must start with {prefix!r}")
            continue
        try:
            rel = rel_path(raw[len(prefix):], spot)
        except ValueError as exc:
            failures.append(str(exc))
            continue
        size = item.get("bytes")
        digest = item.get("sha256")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            failures.append(f"{spot}.bytes: wants a non-negative integer")
            continue
        if not is_hex64(digest):
            failures.append(f"{spot}.sha256: wants 64 lowercase hex characters")
            continue
        if rel in out:
            failures.append(f"{spot}.path: {rel} is listed twice")
            continue
        out[rel] = (size, digest)
    return out, failures


def load_lock(path: Path) -> tuple[dict[str, dict], str]:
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
    index_sha = doc.get("upstream_index")
    if not is_hex64(index_sha):
        fail("lock upstream_index: wants 64 lowercase hex characters")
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
    return out, index_sha


def check_upstream(root: Path, locked: dict[str, dict], index_sha: str) -> list[str]:
    """Verify the pinned upstream record, then compare it to the lock."""
    failures: list[str] = []
    base = root / "skills" / "upstream"
    index_path = base / "skills.json"
    try:
        raw = index_path.read_bytes()
    except OSError as exc:
        return [f"skills/upstream/skills.json: unreadable: {exc}"]
    got_index = sha256_bytes(raw)
    if got_index != index_sha:
        failures.append(
            f"skills/upstream/skills.json: sha256 is {got_index}, lock says {index_sha}"
        )
    try:
        index = json.loads(raw)
    except ValueError as exc:
        return failures + [f"skills/upstream/skills.json: not JSON: {exc}"]
    entries = index.get("skills") if isinstance(index, dict) else None
    if not isinstance(entries, list):
        return failures + ["skills/upstream/skills.json: no 'skills' list"]
    by_name: dict[str, dict] = {}
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            by_name[item["name"]] = item
    referenced: set[str] = set()
    for name in SKILLS:
        item = by_name.get(name)
        if item is None:
            failures.append(f"skills/upstream/skills.json: no entry for {name}")
            continue
        url = item.get("manifest")
        sha = PurePosixPath(url).name if isinstance(url, str) else ""
        if not is_hex64(sha):
            failures.append(f"skills/upstream/skills.json: {name}: manifest URL does not end in a sha256")
            continue
        referenced.add(sha)
        if sha != locked[name]["manifest"]:
            failures.append(
                f"skills/upstream: {name}: index manifest is {sha}, lock says {locked[name]['manifest']}"
            )
        manifest_path = base / "manifests" / sha
        try:
            manifest_raw = manifest_path.read_bytes()
        except OSError as exc:
            failures.append(f"skills/upstream/manifests/{sha}: unreadable: {exc}")
            continue
        got = sha256_bytes(manifest_raw)
        if got != sha:
            failures.append(f"skills/upstream/manifests/{sha}: bytes hash to {got}")
            continue
        try:
            manifest = json.loads(manifest_raw)
        except ValueError as exc:
            failures.append(f"skills/upstream/manifests/{sha}: not JSON: {exc}")
            continue
        listed, problems = manifest_files(manifest, name, f"skills/upstream/manifests/{sha}")
        failures += problems
        if listed:
            failures += diff_maps(listed, locked[name]["files"], f"manifest/{name}/", "manifest", "lock")
    manifests_dir = base / "manifests"
    if manifests_dir.is_dir():
        for path in sorted(manifests_dir.iterdir()):
            if path.is_file() and path.name not in referenced:
                failures.append(f"skills/upstream/manifests/{path.name}: not referenced by the index")
    return failures


def package_manifests(package: Path) -> tuple[dict[str, dict], str, list[str]]:
    """Read dist/skills.json and the five manifests from a package checkout."""
    index_path = package / "dist" / "skills.json"
    try:
        raw = index_path.read_bytes()
    except OSError as exc:
        return {}, "", [f"package index unreadable: {exc}"]
    index_sha = sha256_bytes(raw)
    try:
        index = json.loads(raw)
    except ValueError as exc:
        return {}, index_sha, [f"package index is not JSON: {exc}"]
    entries = index.get("skills") if isinstance(index, dict) else None
    if not isinstance(entries, list):
        return {}, index_sha, ["package index has no 'skills' list"]
    by_name: dict[str, dict] = {}
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            by_name[item["name"]] = item
    failures: list[str] = []
    found: dict[str, dict] = {}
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
        sha = PurePosixPath(url).name if isinstance(url, str) else ""
        if not is_hex64(sha):
            failures.append(f"package/{name}: manifest URL does not end in a sha256")
            continue
        manifest_path = package / "dist" / "manifests" / sha
        try:
            manifest_raw = manifest_path.read_bytes()
        except OSError as exc:
            failures.append(f"package/{name}: manifest unreadable: {exc}")
            continue
        got = sha256_bytes(manifest_raw)
        if got != sha:
            failures.append(f"package/{name}: manifest bytes hash to {got}, not {sha}")
            continue
        try:
            manifest = json.loads(manifest_raw)
        except ValueError as exc:
            failures.append(f"package/{name}: manifest is not JSON: {exc}")
            continue
        listed, problems = manifest_files(manifest, name, f"package/{name}: manifest {sha}")
        failures += problems
        if listed:
            found[name] = {"manifest": sha, "files": listed}
    return found, index_sha, failures


def check(root: Path, lock_path: Path, package: Path | None) -> int:
    locked, index_sha = load_lock(lock_path)
    failures = check_upstream(root, locked, index_sha)
    total = 0
    for name in SKILLS:
        folder = root / "skills" / name
        if not folder.is_dir():
            failures.append(f"skills/{name}/: folder is missing")
            continue
        total += len(locked[name]["files"])
        failures += diff_maps(tree_map(folder), locked[name]["files"], f"skills/{name}/", "tree", "lock")
    if package is not None:
        built, package_index, problems = package_manifests(package)
        failures += problems
        if package_index and package_index != index_sha:
            failures.append(
                f"package dist/skills.json: sha256 is {package_index}, lock says {index_sha} "
                "(the package changed; rerun --write)"
            )
        for name in SKILLS:
            if name not in built:
                continue
            if built[name]["manifest"] != locked[name]["manifest"]:
                failures.append(
                    f"package/{name}: manifest is {built[name]['manifest']}, lock says "
                    f"{locked[name]['manifest']} (the package changed; rerun --write)"
                )
            failures += diff_maps(
                built[name]["files"], locked[name]["files"], f"manifest/{name}/", "package", "lock"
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
    print(f"OK {len(SKILLS)} skills, {total} files match {shown_path(lock_path, root)}{note}")
    return 0


def write(package: Path, root: Path, lock_path: Path) -> int:
    built, index_sha, failures = package_manifests(package)
    for name in SKILLS:
        if name in built:
            failures += diff_maps(
                tree_map(package / name),
                built[name]["files"],
                f"package/{name}/",
                "package",
                "manifest",
            )
    if len(built) != len(SKILLS):
        failures.append("package: not all five skills have a usable manifest")
    if failures:
        for line in failures:
            print(f"FAIL {line}")
        print(f"{len(failures)} finding(s); pinned record not written")
        return 1
    base = root / "skills" / "upstream"
    manifests = base / "manifests"
    manifests.mkdir(parents=True, exist_ok=True)
    (base / "skills.json").write_bytes((package / "dist" / "skills.json").read_bytes())
    wanted: set[str] = set()
    for name in SKILLS:
        sha = built[name]["manifest"]
        wanted.add(sha)
        (manifests / sha).write_bytes((package / "dist" / "manifests" / sha).read_bytes())
    for path in sorted(manifests.iterdir()):
        if path.is_file() and path.name not in wanted:
            path.unlink()
    doc = {
        "schema_version": 1,
        "source": "lighthouse-skills",
        "scope": (
            "Pinned upstream release: the sha256 of skills/upstream/skills.json, each skill's "
            "manifest sha256, and each file's byte count and byte sha256."
        ),
        "upstream_index": index_sha,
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
    print(f"wrote {shown_path(lock_path, root)} and skills/upstream: {len(SKILLS)} skills, {count} files")
    print("Copy the five skill folders, then run the guard without --write.")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="check_skill_drift.py",
        description="Fail when skills/ drifts from the pinned upstream package record.",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="repo root (default: this repo)")
    parser.add_argument("--lock", type=Path, help="lock file (default: <root>/skills/LOCK.json)")
    parser.add_argument("--package", type=Path, help="external lighthouse-skills package folder")
    parser.add_argument("--write", action="store_true", help="refresh the pinned record from --package")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    root = args.root.resolve()
    lock_path = args.lock if args.lock is not None else root / "skills" / "LOCK.json"
    if args.write and args.package is None:
        print("check_skill_drift.py: --write needs --package DIR", file=sys.stderr)
        return 2
    package = args.package.resolve() if args.package is not None else None
    if args.write:
        return write(package, root, lock_path)
    return check(root, lock_path, package)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
