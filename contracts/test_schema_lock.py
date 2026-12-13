#!/usr/bin/env python3
"""Fixtures for the schema lock guard.

Run: python3 -m unittest contracts/test_schema_lock.py -v

Each test copies the guard into a temporary repo tree, writes a lock and schema
fixtures, and runs the guard as a subprocess.  The guard sets its root from the
copied script's path, so it scans only the fixture tree.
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

SCRIPT = Path(__file__).resolve().with_name("check_schema_lock.py")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SchemaLockTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "schemas").mkdir()
        (self.root / "contracts").mkdir()
        self.guard_path = self.root / "contracts" / "check_schema_lock.py"
        shutil.copy2(SCRIPT, self.guard_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_schema(self, name: str, body: bytes = b'{"type": "object"}\n') -> Path:
        path = self.root / "schemas" / name
        path.write_bytes(body)
        return path

    def write_entries(self, entries: list[dict]) -> None:
        (self.root / "schemas" / "LOCK.json").write_text(
            json.dumps({"schema_version": 1, "scope": "test", "locked": entries}, indent=2) + "\n",
            encoding="utf-8",
        )

    def write_lock(self, paths: list[Path]) -> None:
        self.write_entries(
            [
                {"path": path.relative_to(self.root).as_posix(), "sha256": digest(path.read_bytes())}
                for path in paths
            ]
        )

    def guard(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(self.guard_path)],
            text=True,
            capture_output=True,
        )

    def assert_finding(self, proc: subprocess.CompletedProcess, needle: str) -> None:
        output = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 1, output)
        self.assertIn(needle, output)

    def test_faithful_lock_passes(self) -> None:
        schema = self.write_schema("app.schema.json")
        self.write_lock([schema])
        proc = self.guard()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK 1 schema(s) locked", proc.stdout)

    def test_changed_hash_fails(self) -> None:
        schema = self.write_schema("app.schema.json")
        self.write_lock([schema])
        schema.write_bytes(schema.read_bytes() + b"\n")
        proc = self.guard()
        self.assert_finding(proc, "schemas/app.schema.json")
        self.assertIn("sha256 is", proc.stdout)

    def test_missing_file_fails(self) -> None:
        gone = self.write_schema("gone.schema.json", b'{"type": "null"}\n')
        self.write_lock([gone])
        gone.unlink()
        self.assert_finding(self.guard(), "schemas/gone.schema.json: file is missing")

    def test_unlocked_schema_fails(self) -> None:
        locked = self.write_schema("locked.schema.json")
        self.write_schema("extra.schema.json")
        self.write_lock([locked])
        proc = self.guard()
        self.assert_finding(proc, "schemas/extra.schema.json: no lock entry")
        self.assertNotIn("schemas/locked.schema.json", proc.stdout)

    def test_malformed_lock_fails(self) -> None:
        (self.root / "schemas" / "LOCK.json").write_text("{not json\n", encoding="utf-8")
        self.assert_finding(self.guard(), "lock is not JSON")

    def test_duplicate_path_fails(self) -> None:
        schema = self.write_schema("app.schema.json")
        self.write_lock([schema, schema])
        self.assert_finding(self.guard(), "schemas/app.schema.json: listed twice")

    def test_path_outside_repo_fails(self) -> None:
        self.write_entries([{"path": "../outside.schema.json", "sha256": "0" * 64}])
        proc = self.guard()
        self.assert_finding(proc, "../outside.schema.json")
        self.assertIn("path must", proc.stdout)


if __name__ == "__main__":
    unittest.main()
