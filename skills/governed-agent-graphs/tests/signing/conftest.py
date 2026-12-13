"""Shared test keys for signed install traces.

The writer fails closed when no key is configured. These fixtures provide a
generated key pair for the test run and set the same environment variables a
deployment uses, so the tests exercise the real key-source path.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))
os.environ["PYTHONPATH"] = str(SCRIPTS) + os.pathsep + os.environ.get("PYTHONPATH", "")


def _pem_private(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _pem_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture(scope="session")
def trace_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, object]:
    root = tmp_path_factory.mktemp("trace-keys")
    key_id = "test-key"
    private = Ed25519PrivateKey.generate()
    private_path = root / "signing-key.pem"
    private_path.write_bytes(_pem_private(private))
    public_dir = root / "public-keys"
    public_dir.mkdir()
    (public_dir / f"{key_id}.pub").write_bytes(_pem_public(private))
    return {
        "key_id": key_id,
        "private_key": private,
        "private_path": private_path,
        "public_dir": public_dir,
    }


@pytest.fixture(autouse=True)
def trace_signing_env(monkeypatch: pytest.MonkeyPatch, trace_keys: dict[str, object]) -> None:
    monkeypatch.setenv("HORUS_TRACE_SIGNING_KEY", str(trace_keys["private_path"]))
    monkeypatch.setenv("HORUS_TRACE_KEY_ID", str(trace_keys["key_id"]))
    monkeypatch.setenv("HORUS_TRACE_PUBLIC_KEYS", str(trace_keys["public_dir"]))
