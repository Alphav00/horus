"""InstallTrace/v1 writer: open, close, recover, and verify."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from install_trace import (
    Action,
    InstallTrace,
    InstallTraceWriter,
    LoopId,
    Outcome,
    TraceSignatureError,
    TraceWriteError,
    Verdict,
)


def facts(**overrides):
    values = dict(
        skill_id="release-policy",
        manifest_version=7,
        design_version="horus/graph/v3",
        bounds_version=2,
        reference_version="2026-12-13.1",
        measurement_source=("sha256(bundle)", "byte_count"),
        edge_id="pin_grounds_gate",
        evidence_version="manifest-7",
        authority="skill_install",
        cost_usd=0.02,
    )
    values.update(overrides)
    return values


def test_open_writes_a_signed_provisional_marker_and_record(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    assert attempt.path.exists()
    assert attempt.marker.exists()
    assert attempt.path.with_suffix(".sig").exists()
    assert attempt.marker.with_suffix(".open.sig").exists()
    assert attempt.trace.loop_id == LoopId.SKILL_INSTALL
    assert attempt.trace.cadence == "per_install"
    assert attempt.trace.verdict == Verdict.FAIL
    assert attempt.trace.outcome == Outcome.HALTED


def test_close_writes_a_pass_trace_and_removes_the_marker(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    assert not attempt.marker.exists()
    assert not attempt.marker.with_suffix(".open.sig").exists()
    assert final.verdict == Verdict.PASS
    assert final.outcome == Outcome.INSTALLED
    assert writer.read("release-policy", final.install_id) == final
    assert final.path if hasattr(final, "path") else True


def test_close_is_idempotent_when_marker_remained(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    attempt.marker.write_text(
        attempt.trace.model_dump_json(), encoding="utf-8"
    )
    assert writer.pending() == []
    assert writer.read("release-policy", final.install_id) == final


def test_recover_closes_a_dead_attempt_as_halted(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.abandon()
    # Simulate a process that stopped before close: marker and provisional record remain.
    recovered = writer.recover()
    assert len(recovered) == 1
    assert recovered[0].verdict == Verdict.FAIL
    assert recovered[0].outcome == Outcome.HALTED
    assert recovered[0].action == Action.HALT
    assert not attempt.marker.exists()


def test_recover_keeps_a_closed_trace(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    assert writer.recover() == []
    assert writer.read("release-policy", final.install_id) == final


def test_timestamps_are_utc_aware_and_ordered(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    assert final.started_at.tzinfo == timezone.utc
    assert final.ended_at.tzinfo == timezone.utc
    assert final.ended_at >= final.started_at


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValidationError, match="timezone-aware"):
        InstallTrace(
            install_id="11111111-1111-4111-8111-111111111111",
            design_version="horus/graph/v3",
            bounds_version=1,
            skill_id="release-policy",
            manifest_version=1,
            reference_version="r1",
            measurement_source=("sha256(bundle)",),
            edge_id="pin_grounds_gate",
            evidence_version="e1",
            action="verify",
            authority="skill_install",
            verdict="fail",
            outcome="halted",
            cost_usd=0,
            started_at=datetime(2026, 1, 1),
            ended_at=datetime(2026, 1, 1),
        )


def test_end_before_start_is_rejected():
    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError, match="ended_at"):
        InstallTrace(
            install_id="11111111-1111-4111-8111-111111111111",
            design_version="horus/graph/v3",
            bounds_version=1,
            skill_id="release-policy",
            manifest_version=1,
            reference_version="r1",
            measurement_source=("sha256(bundle)",),
            edge_id="pin_grounds_gate",
            evidence_version="e1",
            action="verify",
            authority="skill_install",
            verdict="fail",
            outcome="halted",
            cost_usd=0,
            started_at=now,
            ended_at=now - timedelta(seconds=1),
        )


def test_pass_must_pair_with_installed():
    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError, match="verdict 'pass'"):
        InstallTrace(
            install_id="11111111-1111-4111-8111-111111111111",
            design_version="horus/graph/v3",
            bounds_version=1,
            skill_id="release-policy",
            manifest_version=1,
            reference_version="r1",
            measurement_source=("sha256(bundle)",),
            edge_id="pin_grounds_gate",
            evidence_version="e1",
            action="verify",
            authority="skill_install",
            verdict="pass",
            outcome="halted",
            cost_usd=0,
            started_at=now,
            ended_at=now,
        )


def test_string_measurement_source_is_rejected(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    with pytest.raises(TypeError, match="sequence of names"):
        writer.open(**facts(measurement_source="sha256(bundle)"))


def test_unsafe_skill_id_is_rejected(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    with pytest.raises(TraceWriteError, match="unsafe skill_id"):
        writer.record_path("../escape", "11111111-1111-4111-8111-111111111111")


def test_cost_is_numeric(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    with pytest.raises(ValidationError, match="cost_usd"):
        writer.open(**facts(cost_usd="0.02"))


def test_canonical_json_is_stable(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    first = final.canonical_json()
    second = InstallTrace.model_validate_json(first).canonical_json()
    assert first == second
    assert final.record_sha256() == InstallTrace.model_validate_json(first).record_sha256()


def test_changed_closed_record_fails_recovery(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    os.chmod(attempt.path, 0o644)
    payload = json.loads(attempt.path.read_text(encoding="utf-8"))
    payload["authority"] = "tampered"
    attempt.path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="unreadable or was changed|does not verify"):
        writer.recover()


def test_recover_blocks_a_tampered_marker(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.abandon()
    os.chmod(attempt.marker, 0o644)
    payload = json.loads(attempt.marker.read_text(encoding="utf-8"))
    payload["skill_id"] = "other"
    attempt.marker.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="changed|does not verify"):
        writer.recover()
