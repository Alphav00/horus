"""Shared fixtures for the install-trace signing tests.

The tests run with the skill's pytest.ini, which puts the skill root on
sys.path. The subprocess tests also need ``scripts/`` on PYTHONPATH.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
os.environ["PYTHONPATH"] = str(SCRIPTS) + os.pathsep + os.environ.get("PYTHONPATH", "")

from install_trace import Ed25519Keyring, Ed25519Signer  # noqa: E402


@pytest.fixture()
def signer() -> Ed25519Signer:
    return Ed25519Signer.generate("test-key")


@pytest.fixture()
def keyring(signer: Ed25519Signer) -> Ed25519Keyring:
    return Ed25519Keyring({"test-key": signer.public_key})


@pytest.fixture()
def key_file(tmp_path: Path, signer: Ed25519Signer) -> Path:
    path = tmp_path / "trace-signing-key.pem"
    path.write_bytes(
        signer._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return path


@pytest.fixture()
def keyring_dir(tmp_path: Path, signer: Ed25519Signer) -> Path:
    path = tmp_path / "public-keys"
    path.mkdir()
    (path / "test-key.pub").write_bytes(
        signer.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return path
