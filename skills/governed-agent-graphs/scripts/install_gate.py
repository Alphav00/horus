"""Atomic install gate for Horus skill bundles.

The gate stages a verified bundle, fsyncs it, promotes it to an immutable
version directory, and switches the ``current`` symlink with one atomic
rename. On failure it rolls the link back to the previous version.

Layout under the install root::

    current -> versions/<install_id>   # symlink, the live bundle
    versions/<install_id>/...          # immutable bundle versions
    .staging/<install_id>/...          # in-progress copies
    .previous                          # relative path of the last live version
    .current-*.tmp                     # temporary links (crash leftovers)
    .previous-*.tmp                    # temporary pointers (crash leftovers)

The atomic switch is a symlink replace, not a directory rename over an
existing directory. A directory rename cannot replace a non-empty directory
atomically. The symlink replace can.

Fault injection: pass ``fault=`` a callable. It runs at each named step and may
raise. Tests use it to prove that every failure leaves a complete old or new
bundle, never a mix.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os
import shutil
import uuid
from typing import Callable

from install_trace import (
    Action,
    EdgeId,
    InstallTraceWriter,
    Outcome,
    SKILL_ID_RE,
    TraceSignatureError,
    TraceWriteError,
    Verdict,
)

FAULT_STEPS = (
    "stage.mkdir",
    "stage.copy",
    "stage.fsync_file",
    "stage.fsync_dir",
    "stage.parent_fsync",
    "verify",
    "commit.promote",
    "commit.staging_fsync",
    "commit.previous",
    "commit.link_create",
    "commit.link_fsync",
    "commit.link_replace",
    "commit.parent_fsync",
)

ROLLBACK_FAULT_STEPS = (
    "rollback.remove_current",
    "rollback.link_create",
    "rollback.link_fsync",
    "rollback.link_replace",
    "rollback.parent_fsync",
)

Fault = Callable[[str], None] | None
Verify = Callable[[Path], None] | None


class AtomicInstallError(RuntimeError):
    """The gate refused the install, or the filesystem state is unsafe."""


class RollbackError(AtomicInstallError):
    """The install failed and the rollback also failed.

    The live bundle is still complete, old or new. It is never a mix. The
    original error is kept so the caller can report both causes. Its
    `escalated` flag matches `TraceSignatureError.escalated`: both need a
    human decision, not a halt.
    """

    escalated = True

    def __init__(self, original: BaseException, rollback: BaseException) -> None:
        super().__init__(
            f"rollback failed after install error: {original}; rollback: {rollback}"
        )
        self.original = original
        self.rollback = rollback


@dataclass(frozen=True)
class InstallResult:
    install_id: str
    version_dir: Path
    previous_version: Path | None


@dataclass(frozen=True)
class RecoveryReport:
    removed_staging: tuple[str, ...]
    removed_temp_links: tuple[str, ...]
    linked_version: Path | None


class AtomicInstaller:
    """Stage, promote, and switch a skill bundle without a partial live tree."""

    def __init__(self, root: Path | str, *, fault: Fault = None) -> None:
        self.root = Path(root)
        self.versions = self.root / "versions"
        self.staging = self.root / ".staging"
        self.current = self.root / "current"
        self.previous_pointer = self.root / ".previous"
        self.fault = fault

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    def install(
        self,
        source: Path | str,
        *,
        skill_id: str,
        install_id: str,
        verify: Verify = None,
    ) -> InstallResult:
        """Stage ``source`` and make it live with one atomic link replace."""
        source_path = Path(source)
        if not source_path.is_dir():
            raise AtomicInstallError("source bundle is not a directory")
        if not SKILL_ID_RE.match(skill_id):
            raise AtomicInstallError("unsafe skill_id")
        try:
            canonical = str(uuid.UUID(install_id))
        except ValueError as exc:
            raise AtomicInstallError("install_id must be a UUID") from exc

        root = self.root.resolve()
        if source_path.resolve().is_relative_to(root):
            raise AtomicInstallError("source must be outside the install root")

        self._ensure_layout()
        stage = self.staging / canonical
        version = self.versions / canonical
        if stage.exists() or version.exists():
            raise AtomicInstallError("install_id already exists")

        previous = self._current_target_or_migrate()
        state = {"swapped": False}
        try:
            self._stage(source_path, stage)
            self._fault("verify")
            if verify is not None:
                verify(stage)
            self._fault("commit.promote")
            os.replace(stage, version)
            self._fsync_dir(self.staging)
            self._fault("commit.staging_fsync")
            self._fsync_dir(self.versions)
            self._write_previous(previous)
            self._swap_link(version, "commit", state)
        except BaseException as exc:
            if state["swapped"]:
                try:
                    self._rollback(previous)
                except BaseException as rollback_error:
                    self._cleanup(stage)
                    raise RollbackError(exc, rollback_error) from exc
            self._cleanup(stage)
            raise

        self._cleanup(stage)
        return InstallResult(canonical, version, previous)

    def recover(self) -> RecoveryReport:
        """Remove crash leftovers and restore a known-good current link.

        Run this only when no install is in flight. A live staging directory
        would be removed.
        """
        self._ensure_layout()
        removed_staging: list[str] = []
        for child in sorted(self.staging.iterdir()):
            self._fault("recover.staging")
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink(missing_ok=True)
            removed_staging.append(child.name)

        removed_temps: list[str] = []
        for pattern in (".current-*.tmp", ".previous-*.tmp"):
            for tmp in sorted(self.root.glob(pattern)):
                self._fault("recover.temp_link")
                tmp.unlink(missing_ok=True)
                removed_temps.append(tmp.name)

        linked = self._recover_current()
        self._fsync_dir(self.root)
        return RecoveryReport(tuple(removed_staging), tuple(removed_temps), linked)

    def current_version(self) -> Path | None:
        """Return the live version directory, or None when no link exists."""
        if not self.current.is_symlink():
            return None
        target = self._link_target()
        if target.is_dir() and not target.is_symlink():
            return target
        return None

    # ------------------------------------------------------------------
    # Current link and recovery
    # ------------------------------------------------------------------

    def _link_target(self) -> Path:
        target = (self.root / os.readlink(self.current)).resolve()
        versions = self.versions.resolve()
        if not target.is_relative_to(versions):
            raise AtomicInstallError("current points outside versions/")
        return target

    def _read_previous(self) -> Path | None:
        if not self.previous_pointer.exists():
            return None
        raw = self.previous_pointer.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        candidate = self.root / raw
        target = candidate.resolve()
        if not target.is_relative_to(self.versions.resolve()):
            raise AtomicInstallError(".previous points outside versions/")
        if candidate.is_symlink() or not target.is_dir():
            raise AtomicInstallError(".previous does not name a version directory")
        return target

    def _migrate_legacy(self) -> Path:
        legacy = self.versions / f"legacy-{uuid.uuid4().hex}"
        os.replace(self.current, legacy)
        self._fsync_dir(self.versions)
        self._write_previous(legacy)
        self._swap_link(legacy, "migrate", {"swapped": False})
        return legacy

    def _current_target_or_migrate(self) -> Path | None:
        if self.current.is_symlink():
            target = self._link_target()
            if not target.is_dir():
                raise AtomicInstallError(
                    "current link is broken; run recover() before a new install"
                )
            return target
        if self.current.exists():
            if not self.current.is_dir():
                raise AtomicInstallError(
                    "current is neither a directory nor a symlink; refusing to migrate"
                )
            return self._migrate_legacy()
        return None

    def _recover_current(self) -> Path | None:
        if self.current.is_symlink():
            target = self._link_target()
            if target.is_dir() and not target.is_symlink():
                return target
        elif self.current.exists():
            if not self.current.is_dir():
                raise AtomicInstallError(
                    "current is neither a directory nor a symlink; refusing to guess"
                )
            return self._migrate_legacy()

        previous = self._read_previous()
        if previous is not None and previous.exists():
            self._swap_link(previous, "recover", {"swapped": False})
            return previous
        if self.current.is_symlink():
            self.current.unlink()
            self._fsync_dir(self.root)
        # No trustworthy pointer: leave current absent. A new install can proceed.
        return None

    # ------------------------------------------------------------------
    # Staging and copy
    # ------------------------------------------------------------------

    def _stage(self, source: Path, stage: Path) -> None:
        stage.mkdir(parents=True)
        self._fault("stage.mkdir")
        dir_modes: list[tuple[Path, int]] = []

        for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
            base = Path(dirpath)
            rel = base.relative_to(source)
            target_dir = stage / rel
            target_dir.mkdir(parents=True, exist_ok=True)
            dir_modes.append((target_dir, base.stat().st_mode & 0o777))

            for name in sorted(dirnames):
                if (base / name).is_symlink():
                    raise AtomicInstallError("source contains a symlink")

            for name in sorted(filenames):
                src = base / name
                if src.is_symlink() or not src.is_file():
                    raise AtomicInstallError("source contains a non-regular file")
                dst = target_dir / name
                shutil.copy2(src, dst)
                self._fault("stage.copy")
                self._fsync_file(dst)
                self._fault("stage.fsync_file")

        for target_dir, mode in reversed(dir_modes):
            target_dir.chmod(mode)

        for dirpath, _, _ in os.walk(stage, topdown=False):
            self._fsync_dir(Path(dirpath))
            self._fault("stage.fsync_dir")

        self._fsync_dir(self.staging)
        self._fault("stage.parent_fsync")

    # ------------------------------------------------------------------
    # Commit and rollback
    # ------------------------------------------------------------------

    def _write_previous(self, previous: Path | None) -> None:
        self._fault("commit.previous")
        if previous is None:
            if self.previous_pointer.exists():
                self.previous_pointer.unlink()
                self._fsync_dir(self.root)
            return

        tmp = self.root / f".previous-{uuid.uuid4().hex}.tmp"
        try:
            tmp.write_text(
                os.path.relpath(previous, self.root) + "\n", encoding="utf-8"
            )
            self._fsync_file(tmp)
            os.replace(tmp, self.previous_pointer)
            self._fsync_dir(self.root)
        finally:
            if tmp.exists() or tmp.is_symlink():
                tmp.unlink(missing_ok=True)

    def _swap_link(self, target: Path, prefix: str, state: dict[str, bool]) -> None:
        relative = os.path.relpath(target, self.root)
        tmp = self.root / f".current-{uuid.uuid4().hex}.tmp"
        try:
            self._fault(f"{prefix}.link_create")
            os.symlink(relative, tmp, target_is_directory=True)
            self._fault(f"{prefix}.link_fsync")
            self._fsync_dir(self.root)
            self._fault(f"{prefix}.link_replace")
            os.replace(tmp, self.current)
            state["swapped"] = True
            self._fault(f"{prefix}.parent_fsync")
            self._fsync_dir(self.root)
        finally:
            if tmp.exists() or tmp.is_symlink():
                tmp.unlink(missing_ok=True)

    def _rollback(self, previous: Path | None) -> None:
        if previous is None:
            self._fault("rollback.remove_current")
            if self.current.is_symlink() or self.current.exists():
                self.current.unlink()
            self._fault("rollback.parent_fsync")
            self._fsync_dir(self.root)
            return
        self._swap_link(previous, "rollback", {"swapped": False})

    # ------------------------------------------------------------------
    # Filesystem helpers
    # ------------------------------------------------------------------

    def _ensure_layout(self) -> None:
        self.versions.mkdir(parents=True, exist_ok=True)
        self.staging.mkdir(parents=True, exist_ok=True)
        self._fsync_dir(self.root)

    def _cleanup(self, stage: Path) -> None:
        try:
            self._fault("cleanup.staging")
            if stage.exists():
                shutil.rmtree(stage)
        except Exception:
            # A stale staging directory is recoverable. Do not hide the real error.
            pass

    def _fault(self, step: str) -> None:
        if self.fault is not None:
            self.fault(step)

    @staticmethod
    def _fsync_file(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _live_id(installer: AtomicInstaller) -> str | None:
    try:
        live = installer.current_version()
    except (AtomicInstallError, OSError):
        return None
    return live.name if live is not None else None


def install_with_trace(
    source: Path | str,
    *,
    skill_id: str,
    manifest_version: int,
    reference_version: str,
    evidence_version: str,
    measurement_source: tuple[str, ...],
    verify: Callable[[Path], None],
    install_root: Path | str,
    trace_root: Path | str,
    design_version: str = "horus/skill-install/v1",
    bounds_version: int = 1,
    edge_id: EdgeId | str = EdgeId.PIN_GROUNDS_GATE,
    authority: str = "skill_install",
    cost_usd: float = 0.0,
    installer: AtomicInstaller | None = None,
    writer: InstallTraceWriter | None = None,
) -> InstallResult:
    """Run the gate: recover, reconcile, open a trace, install, and close.

    A pass trace needs a real verify callback and a named measurement source.
    The callback must check the staged tree and raise on a mismatch.
    """
    if not callable(verify):
        raise AtomicInstallError(
            "verify must be a callable; a pass trace needs real verification"
        )
    if isinstance(measurement_source, str) or not measurement_source:
        raise AtomicInstallError(
            "measurement_source must hold at least one measurement name"
        )
    installer = installer or AtomicInstaller(install_root)
    writer = writer or InstallTraceWriter(trace_root)
    installer.recover()

    live = installer.current_version()
    live_id = live.name if live is not None else None
    try:
        for pending in writer.pending():
            if live_id is not None and pending.trace.install_id == live_id:
                pending.close(
                    verdict=Verdict.PASS,
                    outcome=Outcome.INSTALLED,
                    action=Action.WRITE_BUNDLE,
                )
            else:
                pending.halt()
        writer.recover()
    except TraceSignatureError as exc:
        if live_id is not None and live_id in exc.install_ids:
            exc.escalated = True
        raise

    if live_id is not None:
        try:
            live_record = writer.record_path(skill_id, live_id)
        except TraceWriteError as exc:
            raise TraceSignatureError(
                f"the live version {live_id} has no usable install trace",
                install_id=live_id,
                escalated=True,
            ) from exc
        if not live_record.exists():
            raise TraceSignatureError(
                f"the live version {live_id} has no install trace",
                install_id=live_id,
                escalated=True,
            )
        try:
            live_trace = writer.verify_record(live_record)
        except TraceSignatureError as exc:
            exc.escalated = True
            raise
        if (
            live_trace.verdict != Verdict.PASS
            or live_trace.outcome != Outcome.INSTALLED
        ):
            raise TraceSignatureError(
                f"the live version {live_id} has a trace that is not an installed pass",
                install_id=live_id,
                escalated=True,
            )

    with writer.attempt(
        skill_id=skill_id,
        manifest_version=manifest_version,
        design_version=design_version,
        bounds_version=bounds_version,
        reference_version=reference_version,
        measurement_source=measurement_source,
        edge_id=edge_id,
        evidence_version=evidence_version,
        authority=authority,
        cost_usd=cost_usd,
    ) as attempt:
        try:
            result = installer.install(
                source,
                skill_id=skill_id,
                install_id=attempt.trace.install_id,
                verify=verify,
            )
        except BaseException:
            # A rollback can fail after the new version became live. That is
            # not a halt: the complete new bundle is installed and needs a
            # human decision. Close escalated before the context manager halts.
            if _live_id(installer) == attempt.trace.install_id:
                try:
                    attempt.close(
                        verdict=Verdict.FAIL,
                        outcome=Outcome.ESCALATED,
                        action=Action.HALT,
                    )
                except BaseException as close_error:
                    try:
                        existing = writer.verify_record(attempt.path)
                    except TraceWriteError:
                        existing = None
                    if (
                        existing is not None
                        and existing.verdict == Verdict.FAIL
                        and existing.outcome == Outcome.ESCALATED
                    ):
                        raise
                    attempt.abandon()
                    raise TraceSignatureError(
                        "the new version is live but its escalated trace could "
                        "not be signed",
                        install_id=attempt.trace.install_id,
                        escalated=True,
                    ) from close_error
            else:
                try:
                    attempt.halt()
                except BaseException:
                    attempt.abandon()
            raise

        try:
            attempt.close(
                verdict=Verdict.PASS,
                outcome=Outcome.INSTALLED,
                action=Action.WRITE_BUNDLE,
            )
        except BaseException as close_error:
            if _live_id(installer) != attempt.trace.install_id:
                attempt.abandon()
                raise
            # The install is live. A valid pass record means only marker
            # cleanup failed; the evidence is still sound.
            try:
                existing = writer.verify_record(attempt.path)
            except TraceWriteError:
                existing = None
            if (
                existing is not None
                and existing.verdict == Verdict.PASS
                and existing.outcome == Outcome.INSTALLED
            ):
                attempt.abandon()
                return result
            attempt.abandon()
            raise TraceSignatureError(
                "the new version is live but its trace did not close with a "
                "verifiable signature",
                install_id=attempt.trace.install_id,
                escalated=True,
            ) from close_error
        return result
