"""Tests for install_trace.py.

Every test drives the writer through a real temporary directory, so the record
on disk is the thing under test, not an in-memory object.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from install_trace import (
    Action,
    EdgeId,
    InstallTrace,
    InstallTraceWriter,
    Outcome,
    TraceWriteError,
    Verdict,
)

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
SKILL = "horus-skills"


def make_writer(tmp_path: Path, *, clock=None) -> InstallTraceWriter:
    return InstallTraceWriter(tmp_path / "traces", clock=clock or (lambda: NOW))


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


def read_json(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# The record is opened before the bundle write.
# ---------------------------------------------------------------------------

def test_open_writes_record_before_the_body_runs(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    with writer.attempt(**facts()) as attempt:
        # No bundle has been written yet. The record is already on disk.
        assert attempt.path.exists()
        assert attempt.path.read_text(encoding="utf-8").strip()
        on_disk = InstallTrace.model_validate(read_json(attempt.path))
        assert on_disk.verdict == Verdict.FAIL
        assert on_disk.outcome == Outcome.HALTED
        assert on_disk.started_at == NOW
        assert on_disk.ended_at == NOW
        attempt.close(
            verdict=Verdict.PASS,
            outcome=Outcome.INSTALLED,
            action=Action.WRITE_BUNDLE,
        )


def test_open_marker_exists_while_the_attempt_is_open(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    assert attempt.path.with_suffix(".open").exists()
    assert not attempt.closed
    attempt.halt()
    assert not attempt.path.with_suffix(".open").exists()


def test_path_layout_matches_the_contract(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    assert attempt.path.parent == (tmp_path / "traces" / SKILL).resolve()
    assert attempt.path.name == f"{attempt.trace.install_id}.json"
    attempt.halt()


# ---------------------------------------------------------------------------
# The record is closed after the verdict.
# ---------------------------------------------------------------------------

def test_close_writes_the_passing_record(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS,
        outcome=Outcome.INSTALLED,
        action=Action.WRITE_BUNDLE,
        cost_usd=0.0,
    )
    stored = InstallTrace.model_validate(read_json(attempt.path))
    assert stored == final
    assert stored.verdict == Verdict.PASS
    assert stored.outcome == Outcome.INSTALLED
    assert writer.read(SKILL, stored.install_id) == stored


def test_closed_record_is_read_only(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    mode = os.stat(attempt.path).st_mode & 0o777
    assert mode == 0o444


def test_cannot_close_twice(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    with pytest.raises(TraceWriteError, match="INV-T07"):
        attempt.close(verdict=Verdict.FAIL, outcome=Outcome.HALTED, action=Action.HALT)


def test_cannot_rewrite_after_the_marker_is_gone(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.path.with_suffix(".open").unlink()
    with pytest.raises(TraceWriteError, match="INV-T07"):
        attempt.close(
            verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
        )


# ---------------------------------------------------------------------------
# A halted attempt still leaves evidence.
# ---------------------------------------------------------------------------

def test_body_without_close_halts(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    with writer.attempt(**facts()) as attempt:
        pass  # the gate forgot to decide
    stored = InstallTrace.model_validate(read_json(attempt.path))
    assert stored.verdict == Verdict.FAIL
    assert stored.outcome == Outcome.HALTED
    assert stored.action == Action.HALT


def test_exception_halts_and_propagates(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    with pytest.raises(RuntimeError, match="pin mismatch"):
        with writer.attempt(**facts()) as attempt:
            raise RuntimeError("pin mismatch")
    stored = InstallTrace.model_validate(read_json(attempt.path))
    assert stored.verdict == Verdict.FAIL
    assert stored.outcome == Outcome.HALTED


def test_crash_without_close_leaves_a_valid_record(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())  # process dies here
    stored = InstallTrace.model_validate(read_json(attempt.path))
    assert stored.install_id == attempt.trace.install_id
    assert (stored.verdict, stored.outcome) == (Verdict.FAIL, Outcome.HALTED)


# ---------------------------------------------------------------------------
# Recovery closes an attempt whose process stopped.
# ---------------------------------------------------------------------------

def test_pending_lists_open_attempts_only(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    done = writer.open(**facts())
    done.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    live = writer.open(**facts())
    pending = writer.pending()
    assert [item.trace.install_id for item in pending] == [live.trace.install_id]


def test_recover_closes_and_clears_the_marker(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    recovered = writer.recover()
    assert [item.install_id for item in recovered] == [attempt.trace.install_id]
    assert not attempt.path.with_suffix(".open").exists()
    assert writer.pending() == []
    stored = writer.read(SKILL, attempt.trace.install_id)
    assert stored.outcome == Outcome.HALTED


def test_recover_keeps_an_existing_record(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    marker = attempt.path.with_suffix(".open")
    marker.write_text(attempt.trace.canonical_json(), encoding="utf-8")
    recovered = writer.recover()
    assert [item.install_id for item in recovered] == [attempt.trace.install_id]
    stored = writer.read(SKILL, attempt.trace.install_id)
    assert stored.verdict == Verdict.PASS


def test_pending_skips_a_stale_marker_beside_a_closed_record(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    before = closed.record_sha256()
    marker = attempt.path.with_suffix(".open")
    marker.write_text(closed.canonical_json(), encoding="utf-8")

    assert writer.pending() == []
    writer.recover()

    assert not marker.exists()
    assert writer.read(SKILL, closed.install_id).record_sha256() == before


# ---------------------------------------------------------------------------
# The model refuses records the contract refuses.
# ---------------------------------------------------------------------------

def test_unknown_field_is_rejected(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    payload = attempt.trace.model_dump()
    payload["surprise"] = "x"
    with pytest.raises(ValidationError, match="Extra inputs"):
        InstallTrace.model_validate(payload)


def test_unsafe_skill_id_is_rejected(tmp_path: Path) -> None:
    for bad in ("../etc", "Upper", "with/slash", "", "a" * 65):
        with pytest.raises(ValidationError):
            InstallTraceWriter(tmp_path).open(**facts(skill_id=bad))


def test_unknown_edge_id_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        InstallTraceWriter(tmp_path).open(**facts(edge_id="other_edge"))


def test_pass_must_pair_with_installed(tmp_path: Path) -> None:
    writer = InstallTraceWriter(tmp_path)
    attempt = writer.open(**facts())
    with pytest.raises(ValidationError, match="INV-T04"):
        attempt.close(verdict=Verdict.PASS, outcome=Outcome.HALTED, action=Action.HALT)


def test_ended_at_before_started_at_is_rejected(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    with pytest.raises(ValidationError, match="INV-T03"):
        attempt.close(
            verdict=Verdict.FAIL,
            outcome=Outcome.HALTED,
            action=Action.HALT,
            ended_at=NOW - timedelta(seconds=1),
        )


def test_naive_timestamp_is_rejected(tmp_path: Path) -> None:
    writer = make_writer(tmp_path, clock=lambda: datetime(2026, 12, 13, 12, 0))
    with pytest.raises(ValidationError, match="INV-T03"):
        writer.open(**facts())


def test_negative_cost_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        InstallTraceWriter(tmp_path).open(**facts(cost_usd=-0.01))


def test_empty_measurement_source_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        InstallTraceWriter(tmp_path).open(**facts(measurement_source=()))


def test_unknown_install_id_in_read_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(TraceWriteError, match="INV-T05"):
        InstallTraceWriter(tmp_path).read(SKILL, "not-a-uuid")


# ---------------------------------------------------------------------------
# Hashing and shape.
# ---------------------------------------------------------------------------

def test_record_sha256_is_stable(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = attempt.close(
        verdict=Verdict.PASS,
        outcome=Outcome.INSTALLED,
        action=Action.WRITE_BUNDLE,
        cost_usd=0.0,
    )
    assert closed.record_sha256() == closed.record_sha256()
    assert len(closed.record_sha256()) == 64
    other = InstallTrace.model_validate(
        {**closed.model_dump(), "evidence_version": "manifest-4"}
    )
    assert other.record_sha256() != closed.record_sha256()


def test_record_has_every_contract_field(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    expected = {
        "install_id",
        "design_version",
        "bounds_version",
        "skill_id",
        "manifest_version",
        "loop_id",
        "cadence",
        "reference_version",
        "measurement_source",
        "edge_id",
        "evidence_version",
        "action",
        "authority",
        "verdict",
        "outcome",
        "cost_usd",
        "started_at",
        "ended_at",
    }
    assert set(closed.model_dump()) == expected


def test_no_temporary_files_remain(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    leftovers = list(attempt.path.parent.glob(".tmp-*"))
    assert leftovers == []
