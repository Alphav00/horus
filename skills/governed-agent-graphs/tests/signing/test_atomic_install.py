"""Atomic install: one live bundle, no partial tree, rollback on failure."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from install_gate import (
    FAULT_STEPS,
    ROLLBACK_FAULT_STEPS,
    AtomicInstallError,
    AtomicInstaller,
    RollbackError,
)


def make_bundle(root: Path, marker: str) -> Path:
    bundle = root / f"bundle-{marker}"
    bundle.mkdir()
    (bundle / "SKILL.md").write_text(f"version {marker}\n", encoding="utf-8")
    (bundle / "scripts").mkdir()
    (bundle / "scripts" / "run.py").write_text(f"print('{marker}')\n", encoding="utf-8")
    return bundle


def sha(path: Path) -> bytes:
    return path.read_bytes()


def install(installer, source, install_id):
    return installer.install(source, skill_id="release-policy", install_id=install_id)


def test_install_switches_current_to_a_complete_bundle(tmp_path: Path):
    source = make_bundle(tmp_path, "one")
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    result = install(installer, source, "11111111-1111-4111-8111-111111111111")
    assert installer.current.is_symlink()
    assert installer.current_version() == result.version_dir
    assert sha(result.version_dir / "SKILL.md") == b"version one\n"
    assert sha(result.version_dir / "scripts" / "run.py") == b"print('one')\n"
    assert not (root / ".staging" / result.install_id).exists()


def test_second_install_keeps_the_first_version_immutable(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    second = install(
        installer, make_bundle(tmp_path, "two"), "22222222-2222-4222-8222-222222222222"
    )
    assert installer.current_version() == second.version_dir
    assert sha(first.version_dir / "SKILL.md") == b"version one\n"
    assert sha(second.version_dir / "SKILL.md") == b"version two\n"
    assert second.previous_version == first.version_dir


def test_failed_verify_keeps_the_old_bundle_live(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )

    def verify(stage: Path) -> None:
        raise RuntimeError("digest mismatch")

    with pytest.raises(RuntimeError, match="digest mismatch"):
        installer.install(
            make_bundle(tmp_path, "two"),
            skill_id="release-policy",
            install_id="22222222-2222-4222-8222-222222222222",
            verify=verify,
        )
    assert installer.current_version() == first.version_dir
    assert sha(installer.current_version() / "SKILL.md") == b"version one\n"
    assert not (root / "versions" / "22222222-2222-4222-8222-222222222222").exists()


def test_failed_verify_removes_the_staging_tree(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)

    def verify(stage: Path) -> None:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError, match="no"):
        installer.install(
            make_bundle(tmp_path, "one"),
            skill_id="release-policy",
            install_id="11111111-1111-4111-8111-111111111111",
            verify=verify,
        )
    assert not (root / ".staging" / "11111111-1111-4111-8111-111111111111").exists()
    assert installer.current_version() is None


def test_first_install_fault_leaves_no_current_link(tmp_path: Path):
    def fail(step: str) -> None:
        if step == "commit.link_replace":
            raise RuntimeError("link replace")

    root = tmp_path / "installed"
    installer = AtomicInstaller(root, fault=fail)
    with pytest.raises(RuntimeError, match="link replace"):
        install(installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111")
    assert not installer.current.exists()
    assert not installer.current.is_symlink()
    assert installer.current_version() is None


def test_late_fault_rolls_back_to_the_previous_version(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )

    def fail(step: str) -> None:
        if step == "commit.parent_fsync":
            raise RuntimeError("parent fsync")

    faulting = AtomicInstaller(root, fault=fail)
    with pytest.raises(RuntimeError, match="parent fsync"):
        install(
            faulting, make_bundle(tmp_path, "two"), "22222222-2222-4222-8222-222222222222"
        )
    assert faulting.current_version() == first.version_dir
    assert sha(faulting.current_version() / "SKILL.md") == b"version one\n"
    assert not (root / "versions" / "22222222-2222-4222-8222-222222222222").exists()


def test_every_commit_fault_leaves_a_complete_old_or_new_bundle(tmp_path: Path):
    for step in FAULT_STEPS:
        case = tmp_path / step.replace(".", "_")
        case.mkdir()
        root = case / "installed"
        installer = AtomicInstaller(root)
        first = install(
            installer,
            make_bundle(case, "one"),
            "11111111-1111-4111-8111-111111111111",
        )
        state = {"raised": False}

        def fail(current: str) -> None:
            if current == step:
                state["raised"] = True
                raise RuntimeError(f"fault at {step}")

        faulting = AtomicInstaller(root, fault=fail)
        try:
            install(
                faulting,
                make_bundle(case, "two"),
                "22222222-2222-4222-8222-222222222222",
            )
        except RuntimeError:
            pass
        live = faulting.current_version()
        assert live is not None, step
        digest = sha(live / "SKILL.md")
        assert digest in (b"version one\n", b"version two\n"), step
        assert sha(live / "scripts" / "run.py") in (
            b"print('one')\n",
            b"print('two')\n",
        ), step
        assert state["raised"], step
        # The live tree is never a mix of the two versions.
        if digest == b"version one\n":
            assert sha(live / "scripts" / "run.py") == b"print('one')\n", step
        else:
            assert sha(live / "scripts" / "run.py") == b"print('two')\n", step


def test_failed_rollback_is_reported_and_the_new_bundle_stays_complete(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    install(installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111")

    def fail(step: str) -> None:
        if step == "rollback.link_replace":
            raise RuntimeError("rollback failed")
        if step == "commit.parent_fsync":
            raise RuntimeError("commit failed")

    faulting = AtomicInstaller(root, fault=fail)
    with pytest.raises(RollbackError, match="rollback failed"):
        install(
            faulting, make_bundle(tmp_path, "two"), "22222222-2222-4222-8222-222222222222"
        )
    live = faulting.current_version()
    assert live is not None
    assert sha(live / "SKILL.md") == b"version two\n"
    assert sha(live / "scripts" / "run.py") == b"print('two')\n"


def test_source_inside_root_is_rejected(tmp_path: Path):
    root = tmp_path / "installed"
    root.mkdir()
    source = root / "bundle"
    source.mkdir()
    (source / "SKILL.md").write_text("x", encoding="utf-8")
    with pytest.raises(AtomicInstallError, match="outside the install root"):
        AtomicInstaller(root).install(
            source,
            skill_id="release-policy",
            install_id="11111111-1111-4111-8111-111111111111",
        )


def test_symlink_in_source_is_rejected(tmp_path: Path):
    source = make_bundle(tmp_path, "one")
    (source / "link").symlink_to(source / "SKILL.md")
    root = tmp_path / "installed"
    with pytest.raises(AtomicInstallError, match="symlink"):
        AtomicInstaller(root).install(
            source,
            skill_id="release-policy",
            install_id="11111111-1111-4111-8111-111111111111",
        )
    assert AtomicInstaller(root).current_version() is None


def test_duplicate_install_id_is_rejected(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    source = make_bundle(tmp_path, "one")
    install(installer, source, "11111111-1111-4111-8111-111111111111")
    with pytest.raises(AtomicInstallError, match="already exists"):
        install(installer, make_bundle(tmp_path, "two"), "11111111-1111-4111-8111-111111111111")


def test_recover_removes_crash_leftovers_and_restores_current(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    stale = root / ".staging" / "dead"
    stale.mkdir()
    (stale / "leftover").write_text("x", encoding="utf-8")
    temp = root / ".current-dead.tmp"
    temp.symlink_to(first.version_dir, target_is_directory=True)
    report = installer.recover()
    assert report.linked_version == first.version_dir
    assert not stale.exists()
    assert not temp.exists()


def test_recover_rolls_forward_the_previous_version(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    installer.current.unlink()
    report = installer.recover()
    assert report.linked_version == first.version_dir
    assert installer.current.is_symlink()


def test_current_pointing_outside_versions_is_rejected(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    installer.versions.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "current").symlink_to(outside, target_is_directory=True)
    with pytest.raises(AtomicInstallError, match="outside versions"):
        installer.current_version()


def test_previous_pointing_outside_versions_is_rejected(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    installer.versions.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    installer.previous_pointer.write_text("../../outside\n", encoding="utf-8")
    with pytest.raises(AtomicInstallError, match="outside versions"):
        installer._read_previous()


def test_legacy_directory_is_migrated_to_a_version(tmp_path: Path):
    root = tmp_path / "installed"
    root.mkdir()
    (root / "current").mkdir()
    (root / "current" / "SKILL.md").write_text("legacy\n", encoding="utf-8")
    installer = AtomicInstaller(root)
    result = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    assert installer.current.is_symlink()
    assert installer.current_version() == result.version_dir
    assert result.previous_version is not None
    assert sha(result.previous_version / "SKILL.md") == b"legacy\n"


def test_broken_current_symlink_blocks_a_new_install(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    installer.versions.mkdir(parents=True)
    (root / "current").symlink_to(
        root / "versions" / "missing", target_is_directory=True
    )
    with pytest.raises(AtomicInstallError, match="broken"):
        install(installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111")


def test_install_is_idempotent_on_a_recoverable_tree(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    first = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    installer.recover()
    second = install(
        installer, make_bundle(tmp_path, "two"), "22222222-2222-4222-8222-222222222222"
    )
    assert second.previous_version == first.version_dir
    assert installer.current_version() == second.version_dir


def test_rollback_fault_steps_are_declared():
    assert "rollback.link_replace" in ROLLBACK_FAULT_STEPS
    assert "rollback.parent_fsync" in ROLLBACK_FAULT_STEPS
    assert "commit.parent_fsync" in FAULT_STEPS
    assert all(step.startswith(("stage", "verify", "commit")) for step in FAULT_STEPS)


def test_relative_symlink_target_is_used(tmp_path: Path):
    root = tmp_path / "installed"
    installer = AtomicInstaller(root)
    result = install(
        installer, make_bundle(tmp_path, "one"), "11111111-1111-4111-8111-111111111111"
    )
    target = os.readlink(installer.current)
    assert not os.path.isabs(target)
    assert (root / target).resolve() == result.version_dir
