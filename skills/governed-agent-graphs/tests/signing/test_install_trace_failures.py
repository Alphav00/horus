"""Adversarial tests for install_trace.py.

These tests try to break the writer. Each one drives a real failure path:
power loss, disk full, corrupt marker, symlink escape, bad caller data.
A passing test here is a constraint the writer survived, not one it was built
to expect.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from pydantic import ValidationError

import install_trace
from install_trace import (
    Action,
    EdgeId,
    InstallTrace,
    InstallTraceWriter,
    Outcome,
    TraceSignatureError,
    TraceWriteError,
    Verdict,
)

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
SKILL = "horus-skills"


def make_writer(tmp_path: Path) -> InstallTraceWriter:
    return InstallTraceWriter(tmp_path / "traces", clock=lambda: NOW)


def facts(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "skill_id": SKILL,
        "manifest_version": 3,
        "design_version": "horus/skill-install/v1",
        "bounds_version": 1,
        "reference_version": "2026-12-13.1",
        "measurement_source": ("sha256(pin)", "byte_count"),
        "edge_id": EdgeId.PIN_GROUNDS_GATE,
        "evidence_version": "manifest-3",
        "authority": "skill_install",
    }
    base.update(over)
    return base


def pass_close(attempt) -> InstallTrace:
    return attempt.close(
        verdict=Verdict.PASS,
        outcome=Outcome.INSTALLED,
        action=Action.WRITE_BUNDLE,
    )


# ---------------------------------------------------------------------------
# Bad caller data must stop at the door.
# ---------------------------------------------------------------------------

def test_plain_string_measurement_source_is_not_split_into_characters(
    tmp_path: Path,
) -> None:
    # tuple("sha256(pin)") is 11 one-letter sources. A record like that looks
    # valid and names nothing. The writer must refuse the string itself.
    with pytest.raises((TypeError, ValidationError)):
        InstallTraceWriter(tmp_path).open(**facts(measurement_source="sha256(pin)"))


def test_whitespace_only_authority_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="INV-T06"):
        InstallTraceWriter(tmp_path).open(**facts(authority="   "))


def test_string_cost_is_not_silently_coerced(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        InstallTraceWriter(tmp_path).open(**facts(cost_usd="0.5"))


# ---------------------------------------------------------------------------
# Disk and filesystem failures must not leave a half state.
# ---------------------------------------------------------------------------

def test_record_write_failure_removes_the_marker(tmp_path: Path, monkeypatch) -> None:
    writer = make_writer(tmp_path)
    real = InstallTraceWriter._write_atomic
    calls: list[Path] = []

    def flaky(path: Path, trace: InstallTrace) -> None:
        calls.append(path)
        if len(calls) == 2:  # marker ok, record write fails
            raise OSError(28, "No space left on device")
        real(path, trace)

    monkeypatch.setattr(InstallTraceWriter, "_write_atomic", staticmethod(flaky))
    with pytest.raises(OSError, match="No space"):
        writer.open(**facts())
    assert list((tmp_path / "traces").rglob("*.open")) == []
    assert list((tmp_path / "traces").rglob("*.json")) == []


def test_file_sync_failure_leaves_the_old_record_and_no_temp(
    tmp_path: Path, monkeypatch
) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    real_fsync = os.fsync

    def boom(fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(install_trace.os, "fsync", boom)
    with pytest.raises(OSError, match="No space"):
        pass_close(attempt)
    monkeypatch.setattr(install_trace.os, "fsync", real_fsync)

    # The provisional record and the marker survive. No temp file is left.
    assert attempt.path.exists()
    stored = InstallTrace.model_validate_json(attempt.path.read_text())
    assert stored.outcome == Outcome.HALTED
    assert attempt.path.with_suffix(".open").exists()
    assert list(attempt.path.parent.glob(".tmp-*")) == []
    # A retry after the disk frees up closes the attempt.
    final = pass_close(attempt)
    assert final.outcome == Outcome.INSTALLED


def test_killed_process_leaves_valid_halted_evidence(tmp_path: Path) -> None:
    # A real process death, not a simulated one: no finally, no atexit.
    root = tmp_path / "traces"
    script = f'''
import os, sys
sys.path.insert(0, {str(Path(install_trace.__file__).parent)!r})
from install_trace import EdgeId, InstallTraceWriter
writer = InstallTraceWriter({str(root)!r})
attempt = writer.open(
    skill_id={SKILL!r}, manifest_version=3,
    design_version="horus/skill-install/v1", bounds_version=1,
    reference_version="2026-12-13.1",
    measurement_source=("sha256(pin)", "byte_count"),
    edge_id=EdgeId.PIN_GROUNDS_GATE, evidence_version="manifest-3",
    authority="skill_install",
)
print(attempt.trace.install_id, flush=True)
os._exit(9)
'''
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 9, proc.stderr
    install_id = proc.stdout.strip()

    writer = InstallTraceWriter(root)
    # The open record is not evidence until recovery signs a closed record.
    with pytest.raises(TraceSignatureError):
        writer.read(SKILL, install_id)
    assert len(list(root.rglob("*.open"))) == 1
    recovered = writer.recover()
    assert [item.install_id for item in recovered] == [install_id]
    stored = writer.read(SKILL, install_id)
    assert (stored.verdict, stored.outcome) == (Verdict.FAIL, Outcome.HALTED)
    assert list(root.rglob("*.open")) == []
    assert list(root.rglob(".tmp-*")) == []


def test_crash_between_marker_and_record_is_recovered(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.path.unlink()  # power loss after the marker, before the record
    recovered = writer.recover()
    assert [item.install_id for item in recovered] == [attempt.trace.install_id]
    assert not attempt.path.with_suffix(".open").exists()
    stored = writer.read(SKILL, attempt.trace.install_id)
    assert (stored.verdict, stored.outcome) == (Verdict.FAIL, Outcome.HALTED)


def test_recover_restores_read_only_mode_on_an_existing_record(
    tmp_path: Path,
) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = pass_close(attempt)
    os.chmod(attempt.path, 0o644)  # crash before chmod, marker still present
    attempt.path.with_suffix(".open").write_text(closed.canonical_json())
    writer.recover()
    mode = os.stat(attempt.path).st_mode & 0o777
    assert mode == 0o444


def test_recover_returns_the_stored_record_not_the_provisional_one(
    tmp_path: Path,
) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = pass_close(attempt)
    # The stored record differs from the marker, so the two sources can be told
    # apart. A marker that merely repeats the record proves nothing.
    stored = InstallTrace.model_validate(
        {**closed.model_dump(), "evidence_version": "manifest-4"}
    )
    os.chmod(attempt.path, 0o644)
    writer._write_signed_record(attempt.path, stored)
    attempt.path.with_suffix(".open").write_text(closed.canonical_json())
    recovered = writer.recover()
    # The install did pass. Reporting it as halted would be false evidence.
    assert recovered[0].verdict == Verdict.PASS
    assert recovered[0].evidence_version == "manifest-4"
    assert recovered[0].record_sha256() == stored.record_sha256()


# ---------------------------------------------------------------------------
# A corrupt marker must not block recovery of healthy attempts.
# ---------------------------------------------------------------------------

def test_one_corrupt_marker_does_not_block_other_recovery(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    good = writer.open(**facts())
    bad = writer.open(**facts())
    bad.path.with_suffix(".open").write_text("{not json", encoding="utf-8")

    with pytest.raises(TraceWriteError, match="corrupt"):
        writer.recover()

    assert not good.path.with_suffix(".open").exists()
    assert writer.read(SKILL, good.trace.install_id).outcome == Outcome.HALTED
    # The corrupt marker stays on disk for a human to look at.
    assert bad.path.with_suffix(".open").exists()


# ---------------------------------------------------------------------------
# Paths.
# ---------------------------------------------------------------------------

def test_skill_directory_symlink_outside_root_is_refused(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "traces" / SKILL
    link.parent.mkdir(parents=True)
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(TraceWriteError, match="INV-T05"):
        writer.open(**facts())
    assert list(outside.iterdir()) == []


def test_pending_on_a_missing_root_is_empty(tmp_path: Path) -> None:
    assert InstallTraceWriter(tmp_path / "absent").pending() == []


# ---------------------------------------------------------------------------
# Stored records are parsed strictly.
# ---------------------------------------------------------------------------

def test_read_rejects_a_truncated_record(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.path.write_text('{"install_id":', encoding="utf-8")
    with pytest.raises(TraceSignatureError):
        writer.read(SKILL, attempt.trace.install_id)


def test_read_rejects_a_record_with_an_extra_field(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    payload = json.loads(attempt.path.read_text(encoding="utf-8"))
    payload["surprise"] = "x"
    attempt.path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError):
        writer.read(SKILL, attempt.trace.install_id)
