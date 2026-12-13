"""End-to-end tests for signed install traces.

These tests use real Ed25519 keys and real files. They prove the signature is
checked on read, not only written on close, and that a bad trace blocks the
gate instead of becoming evidence.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import uuid

import pytest
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from install_gate import AtomicInstaller, install_with_trace
from install_trace import (
    Action,
    EdgeId,
    Ed25519Keyring,
    Ed25519Signer,
    InstallTrace,
    InstallTraceWriter,
    Outcome,
    TraceSignatureError,
    TraceSigningError,
    TraceVerifier,
    Verdict,
    load_signer_from_env,
)

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
SKILL = "horus-skills"
SKILL_ROOT = Path(__file__).resolve().parents[2]

# One new value per InstallTrace/v1 field. A signed record must not verify
# against a record where any one field holds its mutated value.
MUTATED_VALUES: dict[str, object] = {
    "install_id": "00000000-0000-4000-8000-000000000001",
    "design_version": "horus/skill-install/v1-mutant",
    "bounds_version": 2,
    "skill_id": "horus-skills-mutant",
    "manifest_version": 4,
    "loop_id": "skill_install_mutant",
    "cadence": "per_install_mutant",
    "reference_version": "2026-12-13.2",
    "measurement_source": ["sha256(pin)"],
    "edge_id": "updater_feed_to_gate",
    "evidence_version": "manifest-4",
    "action": "halt",
    "authority": "horus_release_owner",
    "verdict": "fail",
    "outcome": "halted",
    "cost_usd": 1.25,
    "started_at": "2026-12-13T12:00:01+00:00",
    "ended_at": "2026-12-13T12:00:02+00:00",
}


def canonical(payload: object) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(payload: object) -> str:
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def make_writer(root: Path) -> InstallTraceWriter:
    return InstallTraceWriter(root / "traces", clock=lambda: NOW)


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


def close_pass(attempt) -> InstallTrace:
    return attempt.close(
        verdict=Verdict.PASS,
        outcome=Outcome.INSTALLED,
        action=Action.WRITE_BUNDLE,
    )


def rewrite_record(path: Path, **changes: object) -> None:
    os.chmod(path, 0o644)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload.update(changes)
    path.write_text(json.dumps(payload), encoding="utf-8")


# ---------------------------------------------------------------------------
# A genuine record verifies.
# ---------------------------------------------------------------------------


def test_genuine_trace_verifies_through_writer_and_verifier(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)

    assert writer.read(SKILL, closed.install_id).record_sha256() == closed.record_sha256()
    assert (
        TraceVerifier.from_env().verify(attempt.path).record_sha256()
        == closed.record_sha256()
    )
    assert attempt.path.with_suffix(".sig").exists()
    assert not attempt.path.with_suffix(".open").exists()


def test_explicit_keyring_signs_and_verifies(
    tmp_path: Path, trace_keys: dict[str, object]
) -> None:
    keyring = Ed25519Keyring.from_directory(
        trace_keys["public_dir"]  # type: ignore[arg-type]
    )
    writer = InstallTraceWriter(tmp_path / "traces", keyring=keyring)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)

    assert writer.read(SKILL, closed.install_id) == closed
    assert TraceVerifier(keyring).verify(attempt.path) == closed


# ---------------------------------------------------------------------------
# Any change to the full record fails verification.
# ---------------------------------------------------------------------------


def test_tampered_outcome_fails_verification(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)
    rewrite_record(
        attempt.path,
        verdict="fail",
        outcome="escalated",
        action="halt",
    )

    with pytest.raises(TraceSignatureError, match="signature|digest"):
        writer.read(SKILL, closed.install_id)


def test_tampered_install_id_fails_verification(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)
    rewrite_record(attempt.path, install_id=str(uuid.uuid4()))

    with pytest.raises(TraceSignatureError, match="install_id|signature"):
        writer.read(SKILL, closed.install_id)


def test_tampered_timestamp_fails_verification(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)
    rewrite_record(
        attempt.path,
        ended_at=(NOW + timedelta(seconds=1)).isoformat(),
    )

    with pytest.raises(TraceSignatureError, match="signature|digest"):
        writer.read(SKILL, closed.install_id)


@pytest.mark.parametrize("field", sorted(MUTATED_VALUES))
def test_every_trace_field_changes_the_signed_digest(
    tmp_path: Path, field: str
) -> None:
    """A change to any one of the 18 fields must break the signature.

    The record is signed through the writer's own signer and keyring, so the
    baseline path is the real one. The mutated digest is then checked against
    the same public key. A field that the digest skipped would still verify.
    """
    writer = make_writer(tmp_path)
    closed = close_pass(writer.open(**facts()))
    signature = writer.signer.sign(closed)
    writer.keyring.verify(closed, signature)

    payload = closed.model_dump(mode="json")
    assert set(payload) == set(MUTATED_VALUES)
    assert digest(payload) == closed.record_sha256()
    assert payload[field] != MUTATED_VALUES[field]

    mutated = {**payload, field: MUTATED_VALUES[field]}
    assert canonical(mutated) != canonical(payload)
    assert digest(mutated) != closed.record_sha256()

    raw = base64.urlsafe_b64decode(
        signature.signature + "=" * (-len(signature.signature) % 4)
    )
    with pytest.raises(InvalidSignature):
        writer.signer.public_key.verify(raw, bytes.fromhex(digest(mutated)))

    # Where the mutated record still matches the schema, the keyring refuses
    # it end to end, not only at the raw signature step.
    try:
        candidate = InstallTrace.model_validate(mutated)
    except ValidationError:
        candidate = None
    if candidate is not None:
        with pytest.raises(TraceSignatureError):
            writer.keyring.verify(candidate, signature)


def test_mutation_table_covers_every_contract_field() -> None:
    contract = yaml.safe_load(
        (SKILL_ROOT / "references" / "graph-contract.yaml").read_text(encoding="utf-8")
    )
    required = contract["observability"]["artifacts"]["install_trace"]["schema"][
        "required"
    ]
    assert len(required) == 18
    assert set(required) == set(MUTATED_VALUES)


def test_missing_signature_fails_verification(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)
    attempt.path.with_suffix(".sig").unlink()

    with pytest.raises(TraceSignatureError, match="missing"):
        writer.read(SKILL, closed.install_id)


def test_truncated_signature_fails_verification(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    closed = close_pass(attempt)
    signature_file = attempt.path.with_suffix(".sig")
    os.chmod(signature_file, 0o644)
    payload = json.loads(signature_file.read_text(encoding="utf-8"))
    payload["signature"] = payload["signature"][:40]
    signature_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(TraceSignatureError, match="signature|truncated"):
        writer.read(SKILL, closed.install_id)


def test_wrong_key_signature_fails_verification(tmp_path: Path) -> None:
    key_id = str(os.environ["HORUS_TRACE_KEY_ID"])
    wrong_key = Ed25519PrivateKey.generate()
    wrong_signer = Ed25519Signer(wrong_key, key_id)
    wrong_writer = InstallTraceWriter(tmp_path / "wrong", signer=wrong_signer)
    attempt = wrong_writer.open(**facts())
    closed = close_pass(attempt)

    with pytest.raises(TraceSignatureError, match="signature|verify"):
        TraceVerifier.from_env().verify(attempt.path)


# ---------------------------------------------------------------------------
# The provisional path cannot revive an unsigned record.
# ---------------------------------------------------------------------------


def test_unsigned_open_marker_is_rejected(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    marker = attempt.path.with_suffix(".open")
    marker.with_name(marker.name + ".sig").unlink()

    with pytest.raises(TraceSignatureError, match="marker signature"):
        writer.pending()
    with pytest.raises(TraceSignatureError, match="unverifiable"):
        writer.recover()
    assert marker.exists()
    assert not attempt.path.with_suffix(".sig").exists()


def test_signed_marker_cannot_revive_a_tampered_closed_trace(
    tmp_path: Path,
) -> None:
    writer = make_writer(tmp_path)
    attempt = writer.open(**facts())
    marker = attempt.path.with_suffix(".open")
    marker_bytes = marker.read_bytes()
    marker_sig = marker.with_name(marker.name + ".sig")
    marker_sig_bytes = marker_sig.read_bytes()
    close_pass(attempt)

    rewrite_record(attempt.path, evidence_version="manifest-4")
    tampered = attempt.path.read_bytes()
    marker.write_bytes(marker_bytes)
    marker_sig.write_bytes(marker_sig_bytes)

    with pytest.raises(TraceSignatureError, match="signature|digest"):
        writer.pending()
    with pytest.raises(TraceSignatureError, match="unverifiable"):
        writer.recover()
    assert attempt.path.read_bytes() == tampered
    assert marker.exists()


# ---------------------------------------------------------------------------
# An unverifiable trace blocks the gate.
# ---------------------------------------------------------------------------


def test_gate_refuses_a_live_version_without_a_trace(tmp_path: Path) -> None:
    install_root = tmp_path / "install"
    installed = AtomicInstaller(install_root).install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=str(uuid.uuid4()),
    )

    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v2"

    source_v2 = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})
    with pytest.raises(TraceSignatureError) as error:
        install_with_trace(
            source_v2,
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify,
            install_root=install_root,
            trace_root=tmp_path / "traces",
        )

    assert error.value.escalated is True
    assert error.value.install_id == installed.install_id
    assert AtomicInstaller(install_root).current_version() == installed.version_dir
    assert not list((tmp_path / "traces").rglob("*.json"))

    # A valid non-pass trace for the live version is also refused.
    writer = make_writer(tmp_path)
    halted = InstallTrace.model_validate(
        {
            **facts(),
            "install_id": installed.install_id,
            "verdict": Verdict.FAIL,
            "outcome": Outcome.HALTED,
            "action": Action.HALT,
            "cost_usd": 0.0,
            "started_at": NOW,
            "ended_at": NOW,
        }
    )
    writer._write_signed_record(
        writer.record_path(SKILL, installed.install_id), halted
    )
    with pytest.raises(TraceSignatureError) as non_pass:
        install_with_trace(
            source_v2,
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify,
            install_root=install_root,
            trace_root=tmp_path / "traces",
        )

    assert non_pass.value.escalated is True
    assert non_pass.value.install_id == installed.install_id
    assert AtomicInstaller(install_root).current_version() == installed.version_dir


def _install(writer_root: Path, install_root: Path, source: Path, value: bytes) -> None:
    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == value

    install_with_trace(
        source,
        skill_id=SKILL,
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify,
        install_root=install_root,
        trace_root=writer_root,
    )


def test_unverifiable_live_trace_blocks_the_gate_as_escalation(
    tmp_path: Path,
) -> None:
    trace_root = tmp_path / "traces"
    install_root = tmp_path / "install"
    _install(
        trace_root,
        install_root,
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        b"v1",
    )

    traces = list((trace_root / SKILL).glob("*.json"))
    assert len(traces) == 1
    tampered = traces[0]
    rewrite_record(tampered, evidence_version="manifest-4")
    before = tampered.read_bytes()

    def verify_v2(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v2"

    with pytest.raises(TraceSignatureError) as error:
        install_with_trace(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify_v2,
            install_root=install_root,
            trace_root=trace_root,
        )

    assert error.value.escalated is True
    assert tampered.read_bytes() == before
    assert len(list((trace_root / SKILL).glob("*.json"))) == 1
    live = AtomicInstaller(install_root).current_version()
    assert live is not None
    assert (live / "skill.json").read_bytes() == b"v1"


class FailingPassSigner(Ed25519Signer):
    def sign(self, trace: InstallTrace):
        if trace.verdict == Verdict.PASS:
            raise TraceSigningError("injected signing failure")
        return super().sign(trace)


def test_trace_signing_failure_after_live_install_escalates(
    tmp_path: Path, trace_keys: dict[str, object]
) -> None:
    trace_root = tmp_path / "traces"
    install_root = tmp_path / "install"
    signer = FailingPassSigner(
        trace_keys["private_key"],  # type: ignore[arg-type]
        str(trace_keys["key_id"]),
    )
    writer = InstallTraceWriter(trace_root, signer=signer)

    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v1"

    with pytest.raises(TraceSignatureError) as error:
        install_with_trace(
            write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify,
            install_root=install_root,
            trace_root=trace_root,
            writer=writer,
        )

    assert error.value.escalated is True
    live = AtomicInstaller(install_root).current_version()
    assert live is not None
    assert (live / "skill.json").read_bytes() == b"v1"
    assert not list((trace_root / SKILL).glob("*.json"))
    assert (trace_root / SKILL / f"{live.name}.open").exists()
    assert (trace_root / SKILL / f"{live.name}.open.sig").exists()


class FailingEscalatedSigner(Ed25519Signer):
    def sign(self, trace: InstallTrace):
        if trace.outcome == Outcome.ESCALATED:
            raise TraceSigningError("injected escalated signing failure")
        return super().sign(trace)


def test_escalated_signing_failure_after_rollback_failure_escalates(
    tmp_path: Path, trace_keys: dict[str, object]
) -> None:
    trace_root = tmp_path / "traces"
    install_root = tmp_path / "install"

    def verify_v1(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v1"

    install_with_trace(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify_v1,
        install_root=install_root,
        trace_root=trace_root,
    )

    def fault(step: str) -> None:
        if step in {"commit.parent_fsync", "rollback.link_replace"}:
            raise OSError(f"injected {step}")

    def verify_v2(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v2"

    signer = FailingEscalatedSigner(
        trace_keys["private_key"],  # type: ignore[arg-type]
        str(trace_keys["key_id"]),
    )
    writer = InstallTraceWriter(trace_root, signer=signer)
    with pytest.raises(TraceSignatureError) as error:
        install_with_trace(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify_v2,
            install_root=install_root,
            trace_root=trace_root,
            installer=AtomicInstaller(install_root, fault=fault),
            writer=writer,
        )

    live = AtomicInstaller(install_root).current_version()
    assert live is not None
    assert (live / "skill.json").read_bytes() == b"v2"
    assert error.value.escalated is True
    assert error.value.install_id == live.name
    json_files = [
        path for path in (trace_root / SKILL).glob("*.json")
    ]
    assert len(json_files) == 1
    assert all(path.with_suffix(".sig").exists() for path in json_files)
    assert not (trace_root / SKILL / f"{live.name}.json").exists()
    assert (trace_root / SKILL / f"{live.name}.open").exists()
    assert (trace_root / SKILL / f"{live.name}.open.sig").exists()


def test_genuine_trace_survives_gate_startup(tmp_path: Path) -> None:
    trace_root = tmp_path / "traces"
    install_root = tmp_path / "install"
    _install(
        trace_root,
        install_root,
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        b"v1",
    )
    first = next((trace_root / SKILL).glob("*.json"))
    first_hash = InstallTrace.model_validate_json(
        first.read_text(encoding="utf-8")
    ).record_sha256()

    _install(
        trace_root,
        install_root,
        write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
        b"v2",
    )

    stored = InstallTraceWriter(trace_root).read(SKILL, first.stem)
    assert stored.record_sha256() == first_hash
    assert len(list((trace_root / SKILL).glob("*.json"))) == 2


# ---------------------------------------------------------------------------
# Key material is required or rejected.
# ---------------------------------------------------------------------------


def test_bad_signing_key_fails_closed(tmp_path: Path) -> None:
    bad_key = tmp_path / "bad.pem"
    bad_key.write_text("not a private key", encoding="utf-8")
    with pytest.raises(TraceSigningError, match="Ed25519"):
        load_signer_from_env(
            {
                "HORUS_TRACE_SIGNING_KEY": str(bad_key),
                "HORUS_TRACE_KEY_ID": "test-key",
            }
        )


def write_bundle(root: Path, files: dict[str, bytes]) -> Path:
    root.mkdir(parents=True)
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root
