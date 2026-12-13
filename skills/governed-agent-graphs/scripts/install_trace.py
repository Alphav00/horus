"""InstallTrace/v1 writer for the Horus skill-install gate.

The schema is defined in the governed-agent-graphs skill
(`references/graph-contract.yaml`, `observability.artifacts.install_trace`). This module is
the writer side: it opens one record per install attempt before the bundle
write, and closes it after the verdict. A crash or a raise leaves a closed,
halted record, so a failed attempt still has evidence.

The gate is `install_gate.py`. Wire it in like this:

    from install_gate import install_with_trace

    install_with_trace(
        source=bundle_dir,
        skill_id="horus.skills",
        manifest_version=3,
        reference_version="2026-12-13.1",
        evidence_version="manifest-3",
        measurement_source=("sha256(tree)", "byte_count"),
        verify=verify_bundle,       # raises on a mismatch
        install_root="skills",
        trace_root="artifacts/install-traces",
    )

Signing
-------
Every closed trace has a sibling ``<install_id>.sig``. The signature is
Ed25519 over the 32-byte SHA-256 digest of the full canonical record. The
provisional ``.open`` marker also has a signed ``<install_id>.open.sig``.
A marker that does not verify can never become a pass trace.

Key source, in order:

* ``HORUS_TRACE_SIGNING_KEY``: path to an Ed25519 PKCS8 PEM private key, or
  a raw 32-byte private key.
* ``HORUS_TRACE_KEY_ID``: key identifier. Default ``default``.
* ``HORUS_TRACE_PUBLIC_KEYS``: directory of ``<key_id>.pub`` PEM files.

If the signing-key variable is unset, the writer tries
``$XDG_CONFIG_HOME/horus/trace-signing-key.pem``, then
``~/.config/horus/trace-signing-key.pem``. If no key is found, the writer
raises `TraceSigningError` before it writes anything. It never emits an
unsigned trace.

If the public-key directory is unset, the writer trusts only the public key
derived from its own signing key. A read-only verifier needs
``HORUS_TRACE_PUBLIC_KEYS``. A missing, truncated, wrong-key, or changed
signature raises `TraceSignatureError` and blocks the gate.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import uuid
from typing import Callable, Iterator, Literal, Mapping

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

DEFAULT_STORAGE_ROOT = Path("artifacts/install-traces")
RECORD_SUFFIX = ".json"
MARKER_SUFFIX = ".open"
SIGNATURE_SUFFIX = ".sig"

SIGNING_KEY_ENV = "HORUS_TRACE_SIGNING_KEY"
KEY_ID_ENV = "HORUS_TRACE_KEY_ID"
PUBLIC_KEYS_ENV = "HORUS_TRACE_PUBLIC_KEYS"
DEFAULT_KEY_ID = "default"


class LoopId(StrEnum):
    SKILL_INSTALL = "skill_install"


class Cadence(StrEnum):
    PER_INSTALL = "per_install"


class EdgeId(StrEnum):
    UPDATER_FEED_TO_GATE = "updater_feed_to_gate"
    PIN_GROUNDS_GATE = "pin_grounds_gate"


class Action(StrEnum):
    VERIFY = "verify"
    HALT = "halt"
    WRITE_BUNDLE = "write_bundle"


class Verdict(StrEnum):
    PASS = "pass"
    FAIL = "fail"


class Outcome(StrEnum):
    INSTALLED = "installed"
    HALTED = "halted"
    ESCALATED = "escalated"


class TraceWriteError(RuntimeError):
    """The writer refused a write. The record on disk is left as it was."""


class TraceSigningError(TraceWriteError):
    """Key material is missing, unreadable, or unusable."""


class TraceSignatureError(TraceWriteError):
    """A trace or marker cannot be trusted because its signature failed."""

    def __init__(
        self,
        message: str,
        *,
        install_id: str | None = None,
        install_ids: tuple[str, ...] | list[str] | None = None,
        escalated: bool = False,
    ) -> None:
        super().__init__(message)
        ids = list(install_ids or ())
        if install_id is not None and install_id not in ids:
            ids.insert(0, install_id)
        self.install_ids = tuple(ids)
        self.install_id = self.install_ids[0] if self.install_ids else None
        self.escalated = escalated


class StrictTraceModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    if not text or not B64URL_RE.fullmatch(text):
        raise ValueError("INV-T09: signature is not base64url text.")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("INV-T09: signature is not valid base64url.") from exc
    if _b64url_encode(raw) != text:
        raise ValueError("INV-T09: signature must have no padding.")
    return raw


class TraceSignature(StrictTraceModel):
    """The sibling signature file for one trace or one open marker."""

    algorithm: Literal["Ed25519"] = "Ed25519"
    key_id: StrictStr
    record_sha256: StrictStr
    signature: StrictStr

    @field_validator("key_id")
    @classmethod
    def _known_key_shape(cls, value: str) -> str:
        if not KEY_ID_RE.fullmatch(value):
            raise ValueError("INV-T09: key_id must be 1-128 safe characters.")
        return value

    @field_validator("record_sha256")
    @classmethod
    def _digest_shape(cls, value: str) -> str:
        if not HEX_SHA256_RE.fullmatch(value):
            raise ValueError("INV-T09: record_sha256 must be 64 lowercase hex.")
        return value

    @field_validator("signature")
    @classmethod
    def _signature_shape(cls, value: str) -> str:
        raw = _b64url_decode(value)
        if len(raw) != 64:
            raise ValueError("INV-T09: an Ed25519 signature is 64 bytes.")
        return value

    def canonical_json(self) -> str:
        return json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )


class InstallTrace(StrictTraceModel):
    """One record per install attempt. Field set matches InstallTrace/v1."""

    install_id: StrictStr
    design_version: StrictStr
    bounds_version: StrictInt = Field(ge=1)
    skill_id: StrictStr
    manifest_version: StrictInt = Field(ge=1)
    loop_id: LoopId = LoopId.SKILL_INSTALL
    cadence: Cadence = Cadence.PER_INSTALL
    reference_version: StrictStr
    measurement_source: tuple[StrictStr, ...] = Field(min_length=1)
    edge_id: EdgeId
    evidence_version: StrictStr
    action: Action
    authority: StrictStr
    verdict: Verdict
    outcome: Outcome
    cost_usd: float = Field(ge=0, allow_inf_nan=False)
    started_at: datetime
    ended_at: datetime

    @field_validator("install_id")
    @classmethod
    def _canonical_uuid(cls, value: str) -> str:
        try:
            return str(uuid.UUID(value))
        except ValueError as exc:
            raise ValueError("INV-T01: install_id must be a UUID.") from exc

    @field_validator("skill_id")
    @classmethod
    def _safe_skill_id(cls, value: str) -> str:
        if not SKILL_ID_RE.match(value):
            raise ValueError(
                "INV-T02: skill_id must match ^[a-z0-9][a-z0-9-]{0,63}$."
            )
        return value

    @field_validator("design_version", "reference_version", "evidence_version", "authority")
    @classmethod
    def _non_empty_text(cls, value: str) -> str:
        if not value:
            raise ValueError("INV-T06: text fields must not be empty.")
        return value

    @field_validator("measurement_source")
    @classmethod
    def _named_sources(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not item for item in value):
            raise ValueError("INV-T06: measurement_source entries must not be empty.")
        if len(value) > 1 and all(len(item) == 1 for item in value):
            raise ValueError(
                "INV-T06: measurement_source holds names, not single characters. "
                "A string was probably passed where a sequence is required."
            )
        return value

    @field_validator("cost_usd", mode="before")
    @classmethod
    def _numeric_cost(cls, value: object) -> object:
        if isinstance(value, bool) or isinstance(value, str):
            raise ValueError("INV-T06: cost_usd must be a number, not text or a bool.")
        return value

    @field_validator("started_at", "ended_at")
    @classmethod
    def _require_utc_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("INV-T03: timestamps must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _ordered_and_consistent(self) -> InstallTrace:
        if self.ended_at < self.started_at:
            raise ValueError("INV-T03: ended_at must not precede started_at.")
        passed = self.verdict == Verdict.PASS
        installed = self.outcome == Outcome.INSTALLED
        if passed != installed:
            raise ValueError(
                "INV-T04: verdict 'pass' pairs only with outcome 'installed'."
            )
        return self

    def canonical_json(self) -> str:
        payload = self.model_dump(mode="json")
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )

    def record_sha256(self) -> str:
        """Digest of the closed record. The signature covers this value."""
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


def _path_id(path: Path) -> str:
    return path.stem


def _signature_path(record: Path) -> Path:
    if record.name.endswith(MARKER_SUFFIX):
        return record.with_name(record.name + SIGNATURE_SUFFIX)
    return record.with_suffix(SIGNATURE_SUFFIX)


def _is_provisional_trace(trace: InstallTrace) -> bool:
    return (
        trace.verdict == Verdict.FAIL
        and trace.outcome == Outcome.HALTED
        and trace.action == Action.VERIFY
        and trace.ended_at == trace.started_at
    )


class Ed25519Signer:
    """A private Ed25519 key and the key id written into every signature."""

    def __init__(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        if not KEY_ID_RE.fullmatch(key_id):
            raise TraceSigningError("INV-T09: key_id must be 1-128 safe characters.")
        self._private_key = private_key
        self.key_id = key_id

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    @classmethod
    def generate(cls, key_id: str) -> Ed25519Signer:
        return cls(Ed25519PrivateKey.generate(), key_id)

    @classmethod
    def from_key_file(cls, path: Path | str, key_id: str) -> Ed25519Signer:
        path = Path(path)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise TraceSigningError(
                f"INV-T09: cannot read trace signing key at {path}: {exc}"
            ) from exc
        try:
            if raw.lstrip().startswith(b"-----BEGIN"):
                key = serialization.load_pem_private_key(raw, password=None)
            else:
                key = Ed25519PrivateKey.from_private_bytes(raw)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise TraceSigningError(
                f"INV-T09: {path} is not an Ed25519 private key."
            ) from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise TraceSigningError(f"INV-T09: {path} is not an Ed25519 private key.")
        return cls(key, key_id)

    def sign(self, trace: InstallTrace) -> TraceSignature:
        digest = bytes.fromhex(trace.record_sha256())
        signature = self._private_key.sign(digest)
        return TraceSignature(
            key_id=self.key_id,
            record_sha256=trace.record_sha256(),
            signature=_b64url_encode(signature),
        )


class Ed25519Keyring:
    """Trusted public keys, selected by the key id in the signature file."""

    def __init__(self, keys: Mapping[str, Ed25519PublicKey] | None = None) -> None:
        self._keys: dict[str, Ed25519PublicKey] = dict(keys or {})

    def __bool__(self) -> bool:
        return bool(self._keys)

    def add(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        if not KEY_ID_RE.fullmatch(key_id):
            raise TraceSigningError("INV-T09: key_id must be 1-128 safe characters.")
        if not isinstance(public_key, Ed25519PublicKey):
            raise TraceSigningError("INV-T09: public key is not Ed25519.")
        self._keys[key_id] = public_key

    @classmethod
    def from_directory(cls, path: Path | str) -> Ed25519Keyring:
        directory = Path(path)
        if not directory.is_dir():
            raise TraceSigningError(
                f"INV-T09: trace public-key directory not found: {directory}"
            )
        keys: dict[str, Ed25519PublicKey] = {}
        for file in sorted(directory.glob("*.pub")):
            key_id = file.stem
            if not KEY_ID_RE.fullmatch(key_id):
                raise TraceSigningError(
                    f"INV-T09: unsafe public-key file name: {file.name}"
                )
            try:
                key = serialization.load_pem_public_key(file.read_bytes())
            except (ValueError, TypeError, UnsupportedAlgorithm, OSError) as exc:
                raise TraceSigningError(
                    f"INV-T09: cannot read public key {file}: {exc}"
                ) from exc
            if not isinstance(key, Ed25519PublicKey):
                raise TraceSigningError(f"INV-T09: {file} is not an Ed25519 public key.")
            keys[key_id] = key
        if not keys:
            raise TraceSigningError(
                f"INV-T09: no <key_id>.pub files in {directory}"
            )
        return cls(keys)

    def verify(self, trace: InstallTrace, signature: TraceSignature) -> None:
        expected = trace.record_sha256()
        if signature.record_sha256 != expected:
            raise TraceSignatureError(
                "INV-T09: the signature covers a different record digest.",
                install_id=trace.install_id,
            )
        public_key = self._keys.get(signature.key_id)
        if public_key is None:
            raise TraceSignatureError(
                f"INV-T09: no trusted public key for key_id {signature.key_id!r}.",
                install_id=trace.install_id,
            )
        try:
            public_key.verify(
                _b64url_decode(signature.signature), bytes.fromhex(expected)
            )
        except (InvalidSignature, ValueError) as exc:
            raise TraceSignatureError(
                "INV-T09: the trace signature does not verify.",
                install_id=trace.install_id,
            ) from exc


def _signing_key_path(env: Mapping[str, str]) -> Path | None:
    configured = env.get(SIGNING_KEY_ENV)
    if configured:
        return Path(configured).expanduser()
    candidates: list[Path] = []
    xdg = env.get("XDG_CONFIG_HOME")
    if xdg:
        candidates.append(Path(xdg) / "horus" / "trace-signing-key.pem")
    candidates.append(Path.home() / ".config" / "horus" / "trace-signing-key.pem")
    return next((path for path in candidates if path.is_file()), None)


def load_signer_from_env(
    env: Mapping[str, str] | None = None,
) -> Ed25519Signer:
    source = os.environ if env is None else env
    path = _signing_key_path(source)
    if path is None:
        raise TraceSigningError(
            "INV-T09: no trace signing key. Set HORUS_TRACE_SIGNING_KEY to a "
            "PKCS8 PEM file, or place one at "
            "$XDG_CONFIG_HOME/horus/trace-signing-key.pem or "
            "~/.config/horus/trace-signing-key.pem. The gate fails closed."
        )
    key_id = source.get(KEY_ID_ENV) or DEFAULT_KEY_ID
    return Ed25519Signer.from_key_file(path, key_id)


def load_keyring_from_env(
    *,
    signer: Ed25519Signer | None = None,
    env: Mapping[str, str] | None = None,
) -> Ed25519Keyring:
    source = os.environ if env is None else env
    directory = source.get(PUBLIC_KEYS_ENV)
    if directory:
        keyring = Ed25519Keyring.from_directory(Path(directory).expanduser())
    else:
        keyring = Ed25519Keyring()
    if signer is not None:
        keyring.add(signer.key_id, signer.public_key)
    if not keyring:
        raise TraceSigningError(
            "INV-T09: no trace verification keys. Set HORUS_TRACE_PUBLIC_KEYS "
            "to a directory of <key_id>.pub PEM files, or provide a signing key."
        )
    return keyring


def _read_verified(path: Path, keyring: Ed25519Keyring) -> InstallTrace:
    try:
        data = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise TraceWriteError(f"INV-T05: no trace record at {path}") from exc
    except OSError as exc:
        raise TraceSignatureError(
            f"INV-T09: trace record is unreadable: {path}",
            install_id=_path_id(path),
        ) from exc
    try:
        trace = InstallTrace.model_validate_json(data)
    except (ValidationError, UnicodeDecodeError) as exc:
        raise TraceSignatureError(
            f"INV-T09: trace record is unreadable or was changed: {path}",
            install_id=_path_id(path),
        ) from exc
    if trace.install_id != _path_id(path):
        raise TraceSignatureError(
            f"INV-T09: trace path does not match install_id: {path}",
            install_id=_path_id(path),
        )

    signature_file = _signature_path(path)
    try:
        signature = TraceSignature.model_validate_json(
            signature_file.read_text(encoding="utf-8")
        )
    except FileNotFoundError as exc:
        raise TraceSignatureError(
            f"INV-T09: trace signature is missing: {signature_file}",
            install_id=_path_id(path),
        ) from exc
    except (OSError, ValidationError, UnicodeDecodeError) as exc:
        raise TraceSignatureError(
            f"INV-T09: trace signature is malformed or truncated: {signature_file}",
            install_id=_path_id(path),
        ) from exc

    try:
        keyring.verify(trace, signature)
    except TraceSignatureError as exc:
        exc.install_id = _path_id(path)
        exc.install_ids = (_path_id(path),)
        raise
    return trace


class TraceVerifier:
    """Verify a closed trace with a trusted keyring, without a private key."""

    def __init__(self, keyring: Ed25519Keyring) -> None:
        self._keyring = keyring

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TraceVerifier:
        return cls(load_keyring_from_env(env=env))

    def verify(self, path: Path | str) -> InstallTrace:
        return _read_verified(Path(path), self._keyring)


class OpenAttempt:
    """A provisional record that is open on disk."""

    def __init__(
        self,
        writer: InstallTraceWriter,
        trace: InstallTrace,
        path: Path,
        marker: Path,
    ) -> None:
        self._writer = writer
        self._trace = trace
        self._path = path
        self._marker = marker
        self._closed = False
        self._abandoned = False

    @property
    def trace(self) -> InstallTrace:
        return self._trace

    @property
    def path(self) -> Path:
        return self._path

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def abandoned(self) -> bool:
        return self._abandoned

    def abandon(self) -> None:
        """Leave the signed marker for recovery; stop the context manager halting."""
        self._abandoned = True

    def close(
        self,
        *,
        verdict: Verdict | str,
        outcome: Outcome | str,
        action: Action | str,
        cost_usd: float | None = None,
        ended_at: datetime | None = None,
    ) -> InstallTrace:
        if self._closed:
            raise TraceWriteError("INV-T07: this attempt is already closed.")
        if not self._marker.exists():
            raise TraceWriteError(
                "INV-T07: the open marker is gone; refusing to rewrite a closed record."
            )

        if self._path.exists() and not self._path.stat().st_mode & 0o222:
            # A previous close wrote a valid record, then the process failed
            # before removing the marker. Keep that record; do not rewrite it.
            existing = self._writer.verify_record(self._path)
            self._writer._remove_marker(self._marker)
            self._trace = existing
            self._closed = True
            return existing

        payload = self._trace.model_dump()
        payload.update(
            {
                "verdict": verdict,
                "outcome": outcome,
                "action": action,
                "cost_usd": self._trace.cost_usd if cost_usd is None else cost_usd,
                "ended_at": self._writer.clock() if ended_at is None else ended_at,
            }
        )
        final = InstallTrace.model_validate(payload)
        self._writer._write_final_or_discard(self._path, final)
        self._trace = final
        self._closed = True
        self._writer._remove_marker(self._marker)
        return final

    def halt(self, *, action: Action = Action.HALT) -> InstallTrace:
        return self.close(verdict=Verdict.FAIL, outcome=Outcome.HALTED, action=action)


class InstallTraceWriter:
    def __init__(
        self,
        root: Path | str = DEFAULT_STORAGE_ROOT,
        *,
        clock: Callable[[], datetime] = utc_now,
        signer: Ed25519Signer | None = None,
        keyring: Ed25519Keyring | None = None,
    ) -> None:
        self._root = Path(root)
        self.clock = clock
        self._signer = signer if signer is not None else load_signer_from_env()
        if keyring is None:
            keyring = load_keyring_from_env(signer=self._signer)
        else:
            keyring.add(self._signer.key_id, self._signer.public_key)
        self._keyring = keyring

    @property
    def root(self) -> Path:
        return self._root

    @property
    def signer(self) -> Ed25519Signer:
        return self._signer

    @property
    def keyring(self) -> Ed25519Keyring:
        return self._keyring

    def record_path(self, skill_id: str, install_id: str) -> Path:
        if not SKILL_ID_RE.match(skill_id):
            raise TraceWriteError("INV-T05: unsafe skill_id.")
        try:
            canonical = str(uuid.UUID(install_id))
        except ValueError as exc:
            raise TraceWriteError("INV-T05: install_id must be a UUID.") from exc
        root = self._root.resolve()
        path = (self._root / skill_id / f"{canonical}{RECORD_SUFFIX}").resolve()
        if not path.is_relative_to(root):
            raise TraceWriteError("INV-T05: record path escapes the trace root.")
        return path

    def open(
        self,
        *,
        skill_id: str,
        manifest_version: int,
        design_version: str,
        bounds_version: int,
        reference_version: str,
        measurement_source: tuple[str, ...] | list[str],
        edge_id: EdgeId | str,
        evidence_version: str,
        authority: str,
        cost_usd: float = 0.0,
    ) -> OpenAttempt:
        if isinstance(measurement_source, str):
            raise TypeError(
                "measurement_source must be a sequence of names, not a string. "
                'Pass ("sha256(pin)",) with a trailing comma.'
            )
        started = self.clock()
        install_id = str(uuid.uuid4())
        provisional = InstallTrace(
            install_id=install_id,
            design_version=design_version,
            bounds_version=bounds_version,
            skill_id=skill_id,
            manifest_version=manifest_version,
            reference_version=reference_version,
            measurement_source=tuple(measurement_source),
            edge_id=edge_id,
            evidence_version=evidence_version,
            action=Action.VERIFY,
            authority=authority,
            verdict=Verdict.FAIL,
            outcome=Outcome.HALTED,
            cost_usd=cost_usd,
            started_at=started,
            ended_at=started,
        )
        path = self.record_path(provisional.skill_id, provisional.install_id)
        marker = path.with_suffix(MARKER_SUFFIX)
        marker_signature = _signature_path(marker)
        if path.exists() or marker.exists() or marker_signature.exists():
            raise TraceWriteError("INV-T07: a record already exists for this attempt.")
        signature = self._signer.sign(provisional)
        try:
            self._write_atomic(marker, provisional)
            self._write_signature(marker_signature, signature, read_only=False)
            self._write_atomic(path, provisional)
        except BaseException:
            marker.unlink(missing_ok=True)
            marker_signature.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            raise
        return OpenAttempt(self, provisional, path, marker)

    @contextmanager
    def attempt(self, **facts: object) -> Iterator[OpenAttempt]:
        attempt = self.open(**facts)  # type: ignore[arg-type]
        try:
            yield attempt
        except BaseException:
            if not attempt.closed and not attempt.abandoned:
                try:
                    attempt.halt()
                except BaseException:
                    # Keep the original failure. A marker that cannot close
                    # stays on disk and blocks later reads.
                    pass
            raise
        else:
            if not attempt.closed and not attempt.abandoned:
                attempt.halt()

    def read(self, skill_id: str, install_id: str) -> InstallTrace:
        path = self.record_path(skill_id, install_id)
        return self.verify_record(path)

    def verify_record(self, path: Path | str) -> InstallTrace:
        return _read_verified(Path(path), self._keyring)

    def _markers(self) -> list[Path]:
        if not self._root.exists():
            return []
        return sorted(self._root.rglob(f"*{MARKER_SUFFIX}"))

    def _records(self) -> list[Path]:
        if not self._root.exists():
            return []
        records: list[Path] = []
        for path in sorted(self._root.rglob(f"*{RECORD_SUFFIX}")):
            if path.name.startswith(".tmp-"):
                continue
            try:
                uuid.UUID(path.stem)
            except ValueError:
                continue
            records.append(path)
        return records

    def pending(self) -> list[OpenAttempt]:
        """List attempts that have no trusted closed record yet.

        A marker beside a valid signed record is stale: the record is verified
        and kept, and the marker cannot revive it. A marker with no record is
        accepted only if its own signature verifies. A provisional record that
        was changed after signing is rejected, never closed as a pass.
        """
        attempts: list[OpenAttempt] = []
        for marker in self._markers():
            path = marker.with_suffix(RECORD_SUFFIX)
            if path.exists():
                if _record_is_provisional(path):
                    trace = self._read_signed_marker(marker)
                    attempts.append(OpenAttempt(self, trace, path, marker))
                else:
                    self.verify_record(path)
                continue
            trace = self._read_signed_marker(marker)
            attempts.append(OpenAttempt(self, trace, path, marker))
        return attempts

    def recover(self) -> list[InstallTrace]:
        """Close attempts whose process stopped, after verifying them.

        A valid signed record is kept, never rewritten. A provisional record
        is closed only from a signed open marker. A corrupt or unverifiable
        marker or record blocks recovery and stays on disk.
        """
        recovered: list[InstallTrace] = []
        blocked: list[tuple[Path, BaseException]] = []
        processed: set[Path] = set()
        for marker in self._markers():
            processed.add(marker.with_suffix(RECORD_SUFFIX))
            try:
                recovered.append(self._recover_marker(marker))
            except (OSError, ValidationError, UnicodeDecodeError, TraceSignatureError) as exc:
                blocked.append((marker, exc))

        # A closed trace needs no marker. Verify every closed record so a
        # changed record cannot sit in the trace store and pass as evidence.
        for record in self._records():
            if record in processed:
                continue
            try:
                self.verify_record(record)
                os.chmod(record, 0o444)
                signature_file = _signature_path(record)
                if signature_file.exists():
                    os.chmod(signature_file, 0o444)
            except (OSError, ValidationError, UnicodeDecodeError, TraceSignatureError) as exc:
                blocked.append((record, exc))

        if recovered:
            _fsync_dir(self._root)
        if blocked:
            names = ", ".join(str(path) for path, _ in blocked)
            first = blocked[0][1]
            blocked_ids = tuple(
                dict.fromkeys(
                    install_id
                    for _, exc in blocked
                    if (install_id := getattr(exc, "install_id", None))
                )
            )
            raise TraceSignatureError(
                f"INV-T08: {len(blocked)} corrupt or unverifiable marker(s): {names}. "
                "Healthy attempts were recovered; these markers stay on disk.",
                install_id=blocked_ids[0] if blocked_ids else None,
                install_ids=blocked_ids,
            ) from first
        return recovered

    def _recover_marker(self, marker: Path) -> InstallTrace:
        path = marker.with_suffix(RECORD_SUFFIX)
        if path.exists():
            if _record_is_provisional(path):
                provisional = self._read_signed_marker(marker)
                final = self._halted_from(provisional)
                self._write_final_or_discard(path, final)
                self._remove_marker(marker)
                return final
            final = self.verify_record(path)
            os.chmod(path, 0o444)
            signature_file = _signature_path(path)
            if signature_file.exists():
                os.chmod(signature_file, 0o444)
            self._remove_marker(marker)
            return final

        provisional = self._read_signed_marker(marker)
        final = self._halted_from(provisional)
        self._write_final_or_discard(path, final)
        self._remove_marker(marker)
        return final

    def _halted_from(self, provisional: InstallTrace) -> InstallTrace:
        payload = provisional.model_dump()
        payload.update(
            {
                "verdict": Verdict.FAIL,
                "outcome": Outcome.HALTED,
                "action": Action.HALT,
                "ended_at": self.clock(),
            }
        )
        return InstallTrace.model_validate(payload)

    def _read_signed_marker(self, marker: Path) -> InstallTrace:
        try:
            trace = InstallTrace.model_validate_json(
                marker.read_text(encoding="utf-8")
            )
        except (OSError, ValidationError, UnicodeDecodeError) as exc:
            raise TraceSignatureError(
                f"INV-T09: open marker is unreadable or was changed: {marker}",
                install_id=_path_id(marker),
            ) from exc
        if not _is_provisional_trace(trace):
            raise TraceSignatureError(
                f"INV-T09: open marker is not a provisional record: {marker}",
                install_id=_path_id(marker),
            )
        if trace.install_id != _path_id(marker):
            raise TraceSignatureError(
                f"INV-T09: open marker path does not match install_id: {marker}",
                install_id=_path_id(marker),
            )
        signature_file = _signature_path(marker)
        try:
            signature = TraceSignature.model_validate_json(
                signature_file.read_text(encoding="utf-8")
            )
        except FileNotFoundError as exc:
            raise TraceSignatureError(
                f"INV-T09: open marker signature is missing: {signature_file}",
                install_id=_path_id(marker),
            ) from exc
        except (OSError, ValidationError, UnicodeDecodeError) as exc:
            raise TraceSignatureError(
                f"INV-T09: open marker signature is malformed or truncated: "
                f"{signature_file}",
                install_id=_path_id(marker),
            ) from exc
        try:
            self._keyring.verify(trace, signature)
        except TraceSignatureError as exc:
            exc.install_id = _path_id(marker)
            exc.install_ids = (_path_id(marker),)
            raise
        return trace

    def _write_final_or_discard(self, path: Path, trace: InstallTrace) -> None:
        """Write a signed final record, or leave no unsigned record behind."""
        try:
            self._write_signed_record(path, trace)
        except TraceSigningError:
            # No record was written. Remove a provisional record so a signing
            # failure leaves only the signed .open marker as evidence.
            path.unlink(missing_ok=True)
            _signature_path(path).unlink(missing_ok=True)
            _fsync_dir(path.parent)
            raise
        # A write or fsync failure leaves the provisional record and marker.

    def _write_signed_record(self, path: Path, trace: InstallTrace) -> None:
        # Sign and write the signature before the record. A signing failure
        # therefore cannot leave a closed record without a signature.
        signature = self._signer.sign(trace)
        signature_path = _signature_path(path)
        try:
            self._write_signature(signature_path, signature, read_only=True)
        except BaseException:
            signature_path.unlink(missing_ok=True)
            raise
        try:
            self._write_atomic(path, trace)
        except BaseException:
            signature_path.unlink(missing_ok=True)
            _fsync_dir(path.parent)
            raise
        try:
            os.chmod(path, 0o444)
        except BaseException:
            signature_path.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            _fsync_dir(path.parent)
            raise

    def _write_signature(
        self, path: Path, signature: TraceSignature, *, read_only: bool
    ) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (signature.canonical_json() + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=".tmp-", suffix=SIGNATURE_SUFFIX
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
            os.chmod(path, 0o444 if read_only else 0o600)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        _fsync_dir(path.parent)

    def _remove_marker(self, marker: Path) -> None:
        marker.unlink(missing_ok=True)
        _signature_path(marker).unlink(missing_ok=True)
        _fsync_dir(marker.parent)

    @staticmethod
    def _write_atomic(path: Path, trace: InstallTrace) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (trace.canonical_json() + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=".tmp-", suffix=RECORD_SUFFIX
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        _fsync_dir(path.parent)


def _record_is_provisional(path: Path) -> bool:
    try:
        trace = InstallTrace.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError, UnicodeDecodeError):
        return False
    if not _is_provisional_trace(trace):
        return False
    try:
        return bool(path.stat().st_mode & 0o222)
    except OSError:
        return False


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
