#!/usr/bin/env python3
"""Fixtures for the skill mirror drift guard.

Run: python3 -m unittest contracts/test_skill_drift.py -v

Each test builds a small repo under a temporary root: five skill folders, the
pinned upstream index and manifests, and the lock.  The guard runs as a
subprocess with --root, the same way CI runs it without a package tree.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check_skill_drift.py")
SKILLS = (
    "dns-stigmergy",
    "agent-of-phi",
    "golden-ratio-context",
    "agent-ontology-graph",
    "deterministic-code-review",
)
BASE = "https://example.invalid"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_files(marker: str = "v1") -> dict[str, dict[str, bytes]]:
    return {name: {f"{name}.txt": f"{marker} {name}\n".encode()} for name in SKILLS}


def manifest_for(name: str, files: dict[str, bytes]) -> dict:
    return {
        "base": BASE,
        "files": [
            {"bytes": len(data), "path": f"{name}/{rel}", "sha256": digest(data)}
            for rel, data in sorted(files.items())
        ],
        "generated": "2026-12-13T00:00:00Z",
        "skill": name,
        "validator": {"bundle_mode": "FAILURES: 0", "unit_tests": "1/1 OK"},
        "version": "0.1.0",
        "zip": {"bytes": 1, "file": f"{name}.zip", "sha256": "0" * 64},
    }


def release(files: dict[str, dict[str, bytes]]) -> tuple[bytes, dict[str, bytes], dict[str, str]]:
    """Return (index bytes, {manifest sha: manifest bytes}, {skill: manifest sha})."""
    manifests: dict[str, bytes] = {}
    shas: dict[str, str] = {}
    entries = []
    for name in SKILLS:
        raw = (json.dumps(manifest_for(name, files[name]), indent=2, sort_keys=True) + "\n").encode()
        sha = digest(raw)
        manifests[sha] = raw
        shas[name] = sha
        entries.append(
            {
                "bundle": f"{BASE}/v1/artifacts/{'0' * 64}.zip",
                "manifest": f"{BASE}/v1/manifests/{sha}",
                "name": name,
                "version": "0.1.0",
            }
        )
    index = {"kind": "test-index", "note": "fixture", "signed": False, "skills": entries}
    index_raw = (json.dumps(index, indent=2, sort_keys=True) + "\n").encode()
    return index_raw, manifests, shas


def lock_for(files: dict[str, dict[str, bytes]], index_raw: bytes, shas: dict[str, str]) -> dict:
    return {
        "schema_version": 1,
        "source": "test",
        "scope": "fixture",
        "upstream_index": digest(index_raw),
        "skills": [
            {
                "name": name,
                "manifest": shas[name],
                "files": [
                    {"path": rel, "bytes": len(data), "sha256": digest(data)}
                    for rel, data in sorted(files[name].items())
                ],
            }
            for name in SKILLS
        ],
    }


def write_upstream(root: Path, files: dict[str, dict[str, bytes]]) -> None:
    index_raw, manifests, shas = release(files)
    upstream = root / "skills" / "upstream"
    manifests_dir = upstream / "manifests"
    manifests_dir.mkdir(parents=True, exist_ok=True)
    for path in manifests_dir.iterdir():
        path.unlink()
    (upstream / "skills.json").write_bytes(index_raw)
    for sha, raw in manifests.items():
        (manifests_dir / sha).write_bytes(raw)
    (root / "skills" / "LOCK.json").write_text(
        json.dumps(lock_for(files, index_raw, shas), indent=2) + "\n", encoding="utf-8"
    )


def write_mirror(root: Path, files: dict[str, dict[str, bytes]]) -> None:
    for name in SKILLS:
        for rel, data in files[name].items():
            path = root / "skills" / name / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def write_package(package: Path, files: dict[str, dict[str, bytes]]) -> None:
    index_raw, manifests, _ = release(files)
    (package / "dist" / "manifests").mkdir(parents=True, exist_ok=True)
    (package / "dist" / "skills.json").write_bytes(index_raw)
    for sha, raw in manifests.items():
        (package / "dist" / "manifests" / sha).write_bytes(raw)
    for name in SKILLS:
        for rel, data in files[name].items():
            path = package / name / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


class SkillDriftTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.files = make_files("v1")
        write_upstream(self.root, self.files)
        write_mirror(self.root, self.files)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def guard(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.root), *args],
            text=True,
            capture_output=True,
        )

    def assert_finding(self, proc: subprocess.CompletedProcess, needle: str) -> None:
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 1, output)
        self.assertIn(needle, output)

    def test_faithful_mirror_passes(self) -> None:
        proc = self.guard()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK 5 skills, 5 files", proc.stdout)

    def test_mirror_one_release_behind_names_the_file(self) -> None:
        newer = {name: dict(self.files[name]) for name in SKILLS}
        newer["dns-stigmergy"]["dns-stigmergy.txt"] = b"v2 dns-stigmergy\n"
        write_upstream(self.root, newer)
        proc = self.guard()
        self.assert_finding(proc, "skills/dns-stigmergy/dns-stigmergy.txt")
        self.assertIn("lock says", proc.stdout)
        write_mirror(self.root, newer)
        self.assertEqual(self.guard().returncode, 0)

    def test_edited_file_fails(self) -> None:
        path = self.root / "skills" / "dns-stigmergy" / "dns-stigmergy.txt"
        path.write_bytes(path.read_bytes() + b"edit\n")
        self.assert_finding(self.guard(), "skills/dns-stigmergy/dns-stigmergy.txt")

    def test_added_file_fails(self) -> None:
        (self.root / "skills" / "agent-of-phi" / "extra.txt").write_text("x", encoding="utf-8")
        self.assert_finding(self.guard(), "skills/agent-of-phi/extra.txt")

    def test_missing_file_fails(self) -> None:
        (self.root / "skills" / "golden-ratio-context" / "golden-ratio-context.txt").unlink()
        self.assert_finding(self.guard(), "skills/golden-ratio-context/golden-ratio-context.txt")

    def test_missing_folder_fails(self) -> None:
        shutil.rmtree(self.root / "skills" / "agent-ontology-graph")
        self.assert_finding(self.guard(), "skills/agent-ontology-graph/")

    def test_tampered_manifest_fails(self) -> None:
        upstream = self.root / "skills" / "upstream"
        index = json.loads((upstream / "skills.json").read_text(encoding="utf-8"))
        sha = index["skills"][0]["manifest"].rsplit("/", 1)[-1]
        path = upstream / "manifests" / sha
        path.write_bytes(path.read_bytes() + b" ")
        self.assert_finding(self.guard(), "bytes hash to")

    def test_edited_lock_fails(self) -> None:
        path = self.root / "skills" / "LOCK.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["skills"][0]["files"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        self.assert_finding(self.guard(), "skills/dns-stigmergy/dns-stigmergy.txt")

    def test_unreferenced_manifest_fails(self) -> None:
        (self.root / "skills" / "upstream" / "manifests" / ("f" * 64)).write_text("{}", encoding="utf-8")
        self.assert_finding(self.guard(), "not referenced by the index")

    def test_bad_lock_fails(self) -> None:
        path = self.root / "skills" / "LOCK.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["schema_version"] = 2
        path.write_text(json.dumps(doc) + "\n", encoding="utf-8")
        self.assert_finding(self.guard(), "schema_version")

    def test_write_without_package_is_usage_error(self) -> None:
        self.assertEqual(self.guard("--write").returncode, 2)

    def test_write_refreshes_from_package(self) -> None:
        newer = {name: dict(self.files[name]) for name in SKILLS}
        newer["agent-of-phi"]["agent-of-phi.txt"] = b"v2 agent-of-phi\n"
        package = self.root / "pkg"
        write_package(package, newer)
        proc = self.guard("--package", str(package), "--write")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assert_finding(self.guard(), "skills/agent-of-phi/agent-of-phi.txt")
        write_mirror(self.root, newer)
        self.assertEqual(self.guard().returncode, 0)
        self.assertEqual(self.guard("--package", str(package)).returncode, 0)


if __name__ == "__main__":
    unittest.main()
