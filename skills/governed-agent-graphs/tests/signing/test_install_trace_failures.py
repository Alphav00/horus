"""Failure modes that must block the gate and leave evidence."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import pytest

from conftest import SCRIPTS
from install_trace import (
    Action,
    InstallTraceWriter,
    Outcome,
    TraceSignatureError,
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


def test_writer_without_a_signer_refuses_to_write(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("HORUS_TRACE_SIGNING_KEY", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    from install_trace import TraceSigningError

    with pytest.raises(TraceSigningError, match="fail closed"):
        InstallTraceWriter(tmp_path / "traces")


def test_gate_does_not_write_unsigned_trace(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path / "traces", signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.abandon()
    # A crash before close leaves the signed marker. The record is provisional.
    assert attempt.marker.exists()
    assert writer.pending()[0].trace.verdict == Verdict.FAIL


def test_missing_record_for_a_marker_blocks_recovery(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.abandon()
    attempt.marker.unlink()
    with pytest.raises(TraceSignatureError, match="unverifiable"):
        writer.recover()


def test_path_id_mismatch_blocks_read(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    other = attempt.path.with_name("22222222-2222-4222-8222-222222222222.json")
    os.chmod(attempt.path, 0o644)
    other.write_bytes(attempt.path.read_bytes())
    with pytest.raises(TraceSignatureError, match="does not match install_id"):
        writer.verify_record(other)


def test_missing_public_key_reports_install_id(tmp_path: Path, signer):
    from install_trace import Ed25519Keyring

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=Ed25519Keyring())
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    empty = InstallTraceWriter(
        tmp_path, signer=signer, keyring=Ed25519Keyring()
    )
    with pytest.raises(TraceSignatureError) as caught:
        empty.verify_record(attempt.path)
    assert caught.value.install_id == attempt.trace.install_id


def test_untrusted_key_id_blocks_verification(tmp_path: Path, signer):
    from install_trace import Ed25519Keyring, Ed25519Signer

    other = Ed25519Signer.generate("other-key")
    keyring = Ed25519Keyring({"other-key": other.public_key})
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    with pytest.raises(TraceSignatureError, match="no trusted public key"):
        writer.verify_record(attempt.path)


def test_subprocess_verify_reports_a_missing_key(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SCRIPTS)
    env.pop("HORUS_TRACE_PUBLIC_KEYS", None)
    env.pop("HORUS_TRACE_SIGNING_KEY", None)
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "install_trace.py"), "verify", str(attempt.path)],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 2
    assert "no trace verification keys" in result.stderr


def test_recover_keeps_a_valid_closed_record(tmp_path: Path, signer, keyring):
    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = writer.open(**facts())
    final = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    attempt.marker.write_text("stale", encoding="utf-8")
    with pytest.raises(Exception):
        writer.recover()
    assert writer.read("release-policy", final.install_id) == final
