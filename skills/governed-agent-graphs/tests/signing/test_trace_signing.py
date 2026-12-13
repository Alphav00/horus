"""The signed-trace contract: every closed trace carries a verifiable signature."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization

from conftest import SCRIPTS
from install_trace import (
    Action,
    Ed25519Signer,
    InstallTrace,
    Outcome,
    TraceSignature,
    TraceSignatureError,
    TraceSigningError,
    TraceVerifier,
    TraceWriteError,
    Verdict,
)


def open_attempt(writer, **overrides):
    facts = dict(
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
    facts.update(overrides)
    return writer.open(**facts)


def test_closed_trace_has_a_verifiable_signature(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    closed = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    signature_file = attempt.path.with_suffix(".sig")
    assert signature_file.is_file()
    signature = TraceSignature.model_validate_json(
        signature_file.read_text(encoding="utf-8")
    )
    assert signature.algorithm == "Ed25519"
    assert signature.key_id == "test-key"
    assert signature.record_sha256 == closed.record_sha256()
    assert TraceVerifier(keyring).verify(attempt.path) == closed


def test_signature_is_over_the_record_digest(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    trace = attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    signature = TraceSignature.model_validate_json(
        attempt.path.with_suffix(".sig").read_text(encoding="utf-8")
    )
    signature_bytes = bytes.fromhex(signature.record_sha256)
    signer.public_key.verify(
        __import__("base64").urlsafe_b64decode(
            signature.signature + "=" * (-len(signature.signature) % 4)
        ),
        signature_bytes,
    )
    assert signature.record_sha256 == trace.record_sha256()


def test_changed_record_fails_verification(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    os.chmod(attempt.path, 0o644)
    payload = json.loads(attempt.path.read_text(encoding="utf-8"))
    payload["cost_usd"] = 0.99
    attempt.path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="does not verify|changed"):
        TraceVerifier(keyring).verify(attempt.path)


def test_wrong_key_fails_verification(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    wrong = Ed25519Signer.generate("test-key")
    with pytest.raises(TraceSignatureError, match="does not verify"):
        TraceVerifier(Ed25519Keyring({"test-key": wrong.public_key})).verify(
            attempt.path
        )


def test_unknown_key_id_fails(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    with pytest.raises(TraceSignatureError, match="no trusted public key"):
        TraceVerifier(Ed25519Keyring({"other": signer.public_key})).verify(attempt.path)


def test_missing_signature_fails(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    attempt.path.with_suffix(".sig").unlink()
    with pytest.raises(TraceSignatureError, match="signature is missing"):
        TraceVerifier(keyring).verify(attempt.path)


def test_truncated_signature_fails(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    signature_file = attempt.path.with_suffix(".sig")
    signature_file.write_text('{"algorithm": "Ed25519"', encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="malformed or truncated"):
        TraceVerifier(keyring).verify(attempt.path)


def test_signature_sha_mismatch_fails(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    signature_file = attempt.path.with_suffix(".sig")
    os.chmod(signature_file, 0o644)
    payload = json.loads(signature_file.read_text(encoding="utf-8"))
    payload["record_sha256"] = "0" * 64
    signature_file.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="different record digest"):
        TraceVerifier(keyring).verify(attempt.path)


def test_read_only_trace_and_signature(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    assert attempt.path.stat().st_mode & 0o222 == 0
    assert attempt.path.with_suffix(".sig").stat().st_mode & 0o222 == 0


def test_signing_failure_leaves_no_unsigned_record(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    class BrokenSigner(Ed25519Signer):
        def sign(self, trace: InstallTrace) -> TraceSignature:
            raise TraceSigningError("INV-T09: signing key unavailable")

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    broken = InstallTraceWriter(
        tmp_path, signer=BrokenSigner(signer._private_key, "test-key"), keyring=keyring
    )
    attempt = open_attempt(writer)
    attempt.abandon()
    os.chmod(attempt.path, 0o644)
    with pytest.raises(TraceSigningError):
        broken._write_final_or_discard(
            attempt.path,
            InstallTrace.model_validate(
                {
                    **attempt.trace.model_dump(),
                    "verdict": Verdict.PASS,
                    "outcome": Outcome.INSTALLED,
                    "action": Action.WRITE_BUNDLE,
                }
            ),
        )
    assert not attempt.path.exists()
    assert not attempt.path.with_suffix(".sig").exists()
    assert attempt.marker.exists()


def test_no_key_means_no_trace(tmp_path: Path, monkeypatch):
    from install_trace import InstallTraceWriter

    monkeypatch.delenv("HORUS_TRACE_SIGNING_KEY", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("HORUS_TRACE_PUBLIC_KEYS", raising=False)
    with pytest.raises(TraceSigningError, match="no trace signing key"):
        InstallTraceWriter(tmp_path / "traces")
    assert not (tmp_path / "traces").exists()


def test_signer_from_env_file(tmp_path: Path, key_file, monkeypatch, keyring_dir):
    from install_trace import InstallTraceWriter

    monkeypatch.setenv("HORUS_TRACE_SIGNING_KEY", str(key_file))
    monkeypatch.setenv("HORUS_TRACE_PUBLIC_KEYS", str(keyring_dir))
    monkeypatch.setenv("HORUS_TRACE_KEY_ID", "test-key")
    writer = InstallTraceWriter(tmp_path / "traces")
    assert writer.signer.key_id == "test-key"
    assert writer.keyring


def test_empty_public_key_dir_is_rejected(tmp_path: Path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(TraceSigningError, match="no <key_id>.pub"):
        Ed25519Keyring.from_directory(empty)


def test_unsigned_marker_cannot_close(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.marker.with_suffix(".open.sig").unlink()
    with pytest.raises(TraceSignatureError, match="signature is missing"):
        writer.pending()


def test_tampered_marker_cannot_close(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    os.chmod(attempt.marker, 0o644)
    payload = json.loads(attempt.marker.read_text(encoding="utf-8"))
    payload["cost_usd"] = 100.0
    attempt.marker.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(TraceSignatureError, match="changed|does not verify"):
        writer.pending()


def test_verifier_cli_exits_zero_on_a_signed_trace(tmp_path: Path, signer, keyring):
    from install_trace import InstallTraceWriter

    writer = InstallTraceWriter(tmp_path, signer=signer, keyring=keyring)
    attempt = open_attempt(writer)
    attempt.close(
        verdict=Verdict.PASS, outcome=Outcome.INSTALLED, action=Action.WRITE_BUNDLE
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SCRIPTS)
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "test-key.pub").write_bytes(
        signer.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    env["HORUS_TRACE_PUBLIC_KEYS"] = str(key_dir)
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "install_trace.py"),
            "verify",
            str(attempt.path),
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout
