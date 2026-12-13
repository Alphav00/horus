"""Tests for the atomic install gate.

Each test drives a real temporary directory. The live tree is the thing under
test, not an in-memory model.
"""

from __future__ import annotations

from pathlib import Path
import os
import subprocess
import sys
import uuid

import pytest

from install_gate import (
    AtomicInstallError,
    AtomicInstaller,
    FAULT_STEPS,
    ROLLBACK_FAULT_STEPS,
    RollbackError,
    install_with_trace,
)
from install_trace import (
    Action,
    EdgeId,
    InstallTrace,
    InstallTraceWriter,
    Outcome,
    Verdict,
)

SKILL = "horus-skills"


def write_bundle(root: Path, files: dict[str, bytes]) -> Path:
    root.mkdir(parents=True)
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def tree(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            result[str(path.relative_to(root))] = path.read_bytes()
    return result


def make_installer(root: Path, fault=None) -> AtomicInstaller:
    return AtomicInstaller(root / "install", fault=fault)


def new_id() -> str:
    return str(uuid.uuid4())


def fail_at(target: str):
    def fault(step: str) -> None:
        if step == target:
            raise OSError(f"injected {step}")

    return fault


# ---------------------------------------------------------------------------
# The happy path
# ---------------------------------------------------------------------------


def test_first_install_makes_current_the_new_version(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    source = write_bundle(tmp_path / "v1", {"skill.json": b"v1"})

    result = installer.install(source, skill_id=SKILL, install_id=new_id())

    assert installer.current.is_symlink()
    assert installer.current_version() == result.version_dir
    assert tree(installer.current) == {"skill.json": b"v1"}
    assert result.previous_version is None


def test_replacement_keeps_the_old_version_and_switches(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    v2 = installer.install(
        write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
        skill_id=SKILL,
        install_id=new_id(),
    )

    assert installer.current_version() == v2.version_dir
    assert tree(installer.current) == {"skill.json": b"v2"}
    assert v1.version_dir.exists()
    assert tree(v1.version_dir) == {"skill.json": b"v1"}
    assert v2.previous_version == v1.version_dir


# ---------------------------------------------------------------------------
# Fault injection at every step
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("step", FAULT_STEPS)
def test_fault_at_each_step_keeps_the_old_bundle(tmp_path: Path, step: str) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    old_tree = tree(installer.current)
    source = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})

    bad = AtomicInstaller(installer.root, fault=fail_at(step))
    with pytest.raises((OSError, AtomicInstallError)):
        bad.install(source, skill_id=SKILL, install_id=new_id())

    assert bad.current_version() == v1.version_dir
    assert tree(bad.current) == old_tree
    bad.recover()
    assert not list(bad.staging.iterdir())


def test_first_install_fault_after_link_replace_leaves_no_current(
    tmp_path: Path,
) -> None:
    installer = AtomicInstaller(
        tmp_path / "install", fault=fail_at("commit.parent_fsync")
    )
    source = write_bundle(tmp_path / "v1", {"skill.json": b"v1"})

    with pytest.raises(OSError, match="injected"):
        installer.install(source, skill_id=SKILL, install_id=new_id())

    assert not installer.current.exists()
    assert installer.current_version() is None
    installer.recover()
    assert not installer.current.exists()


def test_rollback_failure_reports_both_errors_and_keeps_new_complete(
    tmp_path: Path,
) -> None:
    installer = make_installer(tmp_path)
    installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )

    def fault(step: str) -> None:
        if step in {"commit.parent_fsync", "rollback.link_replace"}:
            raise OSError(f"injected {step}")

    bad = AtomicInstaller(installer.root, fault=fault)
    with pytest.raises(RollbackError) as error:
        bad.install(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            install_id=new_id(),
        )

    assert "injected commit.parent_fsync" in str(error.value)
    assert "injected rollback.link_replace" in str(error.value)
    assert tree(bad.current) == {"skill.json": b"v2"}


def test_rollback_failure_at_parent_fsync_keeps_old_complete(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )

    def fault(step: str) -> None:
        if step in {"commit.parent_fsync", "rollback.parent_fsync"}:
            raise OSError(f"injected {step}")

    bad = AtomicInstaller(installer.root, fault=fault)
    with pytest.raises(RollbackError):
        bad.install(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            install_id=new_id(),
        )

    assert tree(bad.current) == {"skill.json": b"v1"}


def test_verify_failure_leaves_the_old_bundle(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )

    def verify(stage: Path) -> None:
        raise RuntimeError("pin mismatch")

    with pytest.raises(RuntimeError, match="pin mismatch"):
        installer.install(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            install_id=new_id(),
            verify=verify,
        )

    assert tree(installer.current) == {"skill.json": b"v1"}
    assert not list(installer.staging.iterdir())


# ---------------------------------------------------------------------------
# The gate and the trace
# ---------------------------------------------------------------------------


def test_install_with_trace_writes_a_passing_trace(tmp_path: Path) -> None:
    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v1"

    result = install_with_trace(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify,
        install_root=tmp_path / "install",
        trace_root=tmp_path / "traces",
    )

    stored = InstallTraceWriter(tmp_path / "traces").read(SKILL, result.install_id)
    assert stored.verdict == Verdict.PASS
    assert stored.outcome == Outcome.INSTALLED
    assert stored.action == Action.WRITE_BUNDLE
    assert AtomicInstaller(tmp_path / "install").current_version() == result.version_dir


def test_install_with_trace_writes_a_halted_trace(tmp_path: Path) -> None:
    def verify(stage: Path) -> None:
        raise RuntimeError("pin mismatch")

    with pytest.raises(RuntimeError, match="pin mismatch"):
        install_with_trace(
            write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify,
            install_root=tmp_path / "install",
            trace_root=tmp_path / "traces",
        )

    trace_file = next((tmp_path / "traces" / SKILL).glob("*.json"))
    stored = InstallTrace.model_validate_json(trace_file.read_text(encoding="utf-8"))
    assert stored.verdict == Verdict.FAIL
    assert stored.outcome == Outcome.HALTED
    assert AtomicInstaller(tmp_path / "install").current_version() is None


# ---------------------------------------------------------------------------
# Safety and recovery
# ---------------------------------------------------------------------------


def test_source_symlink_is_rejected(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    source = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})
    (source / "link").symlink_to(outside, target_is_directory=True)

    with pytest.raises(AtomicInstallError, match="symlink"):
        installer.install(source, skill_id=SKILL, install_id=new_id())

    assert tree(installer.current) == {"skill.json": b"v1"}


def test_recover_removes_stale_staging_and_temp_links(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    stale = installer.staging / "stale"
    stale.mkdir()
    (stale / "part").write_bytes(b"x")
    current_tmp = installer.root / ".current-stale.tmp"
    current_tmp.symlink_to(os.path.relpath(v1.version_dir, installer.root))
    (installer.root / ".previous-stale.tmp").write_text("x", encoding="utf-8")

    report = installer.recover()

    assert "stale" in report.removed_staging
    assert {".current-stale.tmp", ".previous-stale.tmp"} <= set(
        report.removed_temp_links
    )
    assert installer.current_version() == v1.version_dir


def test_recover_links_previous_when_current_is_missing(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    installer.install(
        write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    installer.current.unlink()

    report = installer.recover()

    assert report.linked_version == v1.version_dir
    assert installer.current_version() == v1.version_dir
    assert tree(installer.current) == {"skill.json": b"v1"}


def test_recover_without_previous_leaves_current_absent(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    installer.current.unlink()

    report = installer.recover()

    assert report.linked_version is None
    assert not installer.current.exists()


def test_legacy_real_directory_is_migrated(tmp_path: Path) -> None:
    root = tmp_path / "install"
    legacy = root / "current"
    legacy.mkdir(parents=True)
    (legacy / "legacy.txt").write_bytes(b"old")
    installer = AtomicInstaller(root)
    source = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})

    result = installer.install(source, skill_id=SKILL, install_id=new_id())

    assert installer.current.is_symlink()
    assert tree(installer.current) == {"skill.json": b"v2"}
    assert result.previous_version is not None
    assert tree(result.previous_version) == {"legacy.txt": b"old"}


def test_crash_during_staging_leaves_the_old_bundle(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    source = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})
    install_id = new_id()
    root = str(installer.root)
    script = f"""
import os, sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
from install_gate import AtomicInstaller
installer = AtomicInstaller({root!r}, fault=lambda step: os._exit(9) if step == "stage.copy" else None)
installer.install({str(source)!r}, skill_id={SKILL!r}, install_id={install_id!r})
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert proc.returncode == 9, proc.stderr
    installer.recover()
    assert installer.current_version() == v1.version_dir
    assert tree(installer.current) == {"skill.json": b"v1"}
    assert not list(installer.staging.iterdir())


def test_crash_after_promote_leaves_the_old_bundle(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    v1 = installer.install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=new_id(),
    )
    source = write_bundle(tmp_path / "v2", {"skill.json": b"v2"})
    install_id = new_id()
    root = str(installer.root)
    script = f"""
import os, sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
from install_gate import AtomicInstaller
installer = AtomicInstaller({root!r}, fault=lambda step: os._exit(9) if step == "commit.staging_fsync" else None)
installer.install({str(source)!r}, skill_id={SKILL!r}, install_id={install_id!r})
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert proc.returncode == 9, proc.stderr
    installer.recover()
    assert installer.current_version() == v1.version_dir
    assert tree(installer.current) == {"skill.json": b"v1"}
    assert not list(installer.staging.iterdir())


def test_gate_reconciles_a_live_bundle_to_a_passing_trace(tmp_path: Path) -> None:
    trace_root = tmp_path / "traces"
    install_root = tmp_path / "install"
    writer = InstallTraceWriter(trace_root)
    attempt = writer.open(
        skill_id=SKILL,
        manifest_version=3,
        design_version="horus/skill-install/v1",
        bounds_version=1,
        reference_version="2026-12-13.1",
        measurement_source=("sha256(tree)", "byte_count"),
        edge_id=EdgeId.PIN_GROUNDS_GATE,
        evidence_version="manifest-3",
        authority="skill_install",
    )
    AtomicInstaller(install_root).install(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        install_id=attempt.trace.install_id,
    )

    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v2"

    install_with_trace(
        write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
        skill_id=SKILL,
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify,
        install_root=install_root,
        trace_root=trace_root,
    )

    stored = writer.read(SKILL, attempt.trace.install_id)
    assert stored.verdict == Verdict.PASS
    assert stored.outcome == Outcome.INSTALLED
    assert stored.action == Action.WRITE_BUNDLE


def test_recover_removes_broken_current_without_previous(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.recover()
    installer.current.symlink_to("versions/missing", target_is_directory=True)

    report = installer.recover()

    assert report.linked_version is None
    assert not installer.current.is_symlink()
    assert not installer.current.exists()


def test_directory_modes_are_preserved(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    source = write_bundle(tmp_path / "v1", {"skill.json": b"v1"})
    private = source / "private"
    private.mkdir()
    private.chmod(0o700)
    (private / "secret").write_bytes(b"x")

    result = installer.install(source, skill_id=SKILL, install_id=new_id())

    assert (result.version_dir / "private").stat().st_mode & 0o777 == 0o700
    assert (result.version_dir / "private" / "secret").read_bytes() == b"x"


@pytest.mark.parametrize("rollback_step", ROLLBACK_FAULT_STEPS)
def test_rollback_fault_at_each_step_keeps_a_complete_bundle(
    tmp_path: Path, rollback_step: str
) -> None:
    installer = make_installer(tmp_path)
    if rollback_step != "rollback.remove_current":
        installer.install(
            write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
            skill_id=SKILL,
            install_id=new_id(),
        )

    def fault(step: str) -> None:
        if step in {"commit.parent_fsync", rollback_step}:
            raise OSError(f"injected {step}")

    bad = AtomicInstaller(installer.root, fault=fault)
    with pytest.raises(RollbackError) as error:
        bad.install(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            install_id=new_id(),
        )

    assert "injected commit.parent_fsync" in str(error.value)
    live = bad.current_version()
    assert live is not None
    wanted = (
        {"skill.json": b"v1"}
        if rollback_step == "rollback.parent_fsync"
        else {"skill.json": b"v2"}
    )
    assert tree(live) == wanted


# ---------------------------------------------------------------------------
# The gate refuses false evidence.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_verify", [None, "verify"])
def test_gate_refuses_a_verify_that_is_not_callable(
    tmp_path: Path, bad_verify: object
) -> None:
    with pytest.raises(AtomicInstallError, match="verify"):
        install_with_trace(
            write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=bad_verify,  # type: ignore[arg-type]
            install_root=tmp_path / "install",
            trace_root=tmp_path / "traces",
        )

    assert not (tmp_path / "traces").exists()
    assert not (tmp_path / "install").exists()


def test_gate_escalates_when_rollback_fails_with_new_bundle_live(
    tmp_path: Path,
) -> None:
    root = tmp_path / "install"
    trace_root = tmp_path / "traces"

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
        install_root=root,
        trace_root=trace_root,
    )

    def fault(step: str) -> None:
        if step in {"commit.parent_fsync", "rollback.link_replace"}:
            raise OSError(f"injected {step}")

    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v2"

    bad = AtomicInstaller(root, fault=fault)
    with pytest.raises(RollbackError) as error:
        install_with_trace(
            write_bundle(tmp_path / "v2", {"skill.json": b"v2"}),
            skill_id=SKILL,
            manifest_version=3,
            reference_version="2026-12-13.1",
            evidence_version="manifest-3",
            measurement_source=("sha256(tree)", "byte_count"),
            verify=verify,
            install_root=root,
            trace_root=trace_root,
            installer=bad,
        )

    assert error.value.escalated is True
    assert tree(bad.current) == {"skill.json": b"v2"}
    traces = list((trace_root / SKILL).glob("*.json"))
    assert len(traces) == 2
    stored = [
        InstallTrace.model_validate_json(path.read_text(encoding="utf-8"))
        for path in traces
    ]
    escalated = [item for item in stored if item.outcome == Outcome.ESCALATED]
    assert len(escalated) == 1
    assert (escalated[0].verdict, escalated[0].outcome, escalated[0].action) == (
        Verdict.FAIL,
        Outcome.ESCALATED,
        Action.HALT,
    )


def test_gate_keeps_a_closed_trace_when_a_stale_marker_exists(
    tmp_path: Path,
) -> None:
    trace_root = tmp_path / "traces"
    writer = InstallTraceWriter(trace_root)
    attempt = writer.open(
        skill_id=SKILL,
        manifest_version=3,
        design_version="horus/skill-install/v1",
        bounds_version=1,
        reference_version="2026-12-13.1",
        measurement_source=("sha256(tree)", "byte_count"),
        edge_id=EdgeId.PIN_GROUNDS_GATE,
        evidence_version="manifest-3",
        authority="skill_install",
    )
    closed = attempt.close(
        verdict=Verdict.PASS,
        outcome=Outcome.INSTALLED,
        action=Action.WRITE_BUNDLE,
    )
    before = closed.record_sha256()
    marker = attempt.path.with_suffix(".open")
    marker.write_text(closed.canonical_json(), encoding="utf-8")

    def verify(stage: Path) -> None:
        assert (stage / "skill.json").read_bytes() == b"v1"

    install_with_trace(
        write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
        skill_id=SKILL,
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify,
        install_root=tmp_path / "install",
        trace_root=trace_root,
    )

    after = writer.read(SKILL, closed.install_id)
    assert after.record_sha256() == before
    assert not marker.exists()


# ---------------------------------------------------------------------------
# The gate refuses an unsafe current path.
# ---------------------------------------------------------------------------


def test_current_regular_file_is_refused_not_migrated(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.recover()
    installer.current.write_text("not a bundle", encoding="utf-8")

    with pytest.raises(AtomicInstallError, match="neither"):
        installer.recover()
    assert installer.current.is_file()

    with pytest.raises(AtomicInstallError, match="neither"):
        installer.install(
            write_bundle(tmp_path / "v1", {"skill.json": b"v1"}),
            skill_id=SKILL,
            install_id=new_id(),
        )
    assert installer.current.is_file()


def test_previous_must_name_a_version_directory(tmp_path: Path) -> None:
    installer = make_installer(tmp_path)
    installer.recover()
    bogus = installer.versions / "bogus"
    bogus.write_bytes(b"x")
    installer.previous_pointer.write_text("versions/bogus\n", encoding="utf-8")

    with pytest.raises(AtomicInstallError, match="previous"):
        installer.recover()


# ---------------------------------------------------------------------------
# The staging tree is really fsynced.
# ---------------------------------------------------------------------------


def test_staging_fsyncs_every_file_and_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    installer = make_installer(tmp_path)
    source = write_bundle(
        tmp_path / "v1",
        {"skill.json": b"v1", "nested/data.bin": b"payload"},
    )
    seen_files: list[Path] = []
    seen_dirs: list[Path] = []
    real_file = AtomicInstaller._fsync_file
    real_dir = AtomicInstaller._fsync_dir

    def spy_file(path: Path) -> None:
        seen_files.append(Path(path))
        real_file(path)

    def spy_dir(path: Path) -> None:
        seen_dirs.append(Path(path))
        real_dir(path)

    monkeypatch.setattr(AtomicInstaller, "_fsync_file", staticmethod(spy_file))
    monkeypatch.setattr(AtomicInstaller, "_fsync_dir", staticmethod(spy_dir))

    result = installer.install(source, skill_id=SKILL, install_id=new_id())
    stage = installer.staging / result.install_id

    assert {path for path in seen_files if path.is_relative_to(stage)} == {
        stage / "skill.json",
        stage / "nested" / "data.bin",
    }
    assert {path for path in seen_dirs if path.is_relative_to(stage)} == {
        stage,
        stage / "nested",
    }
    assert installer.staging in seen_dirs
