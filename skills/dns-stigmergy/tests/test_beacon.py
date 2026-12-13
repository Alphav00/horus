"""Tests for the DNS beacon parser and checker."""

from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import beacon  # noqa: E402

BASE = (
    "v=h3; seq=1381; exp=1797164136; light=GpFl3W; period=120s; "
    "range=read; use=landfall; map=lat/01; h=Bgr-j6MAVxHF1UG7NmueSw"
)
NOW = 1797164000
SIG = base64.urlsafe_b64encode(bytes(range(64))).decode("ascii").rstrip("=")
GOOD = BASE + "; sig=" + SIG


def with_field(name: str, value: str) -> str:
    parts = []
    for raw in BASE.split(";"):
        key, old = raw.strip().split("=", 1)
        parts.append(f"{key}={value}" if key == name else f"{key}={old}")
    return "; ".join(parts) + "; sig=" + SIG


def without_field(name: str) -> str:
    parts = []
    for raw in BASE.split(";"):
        key, value = raw.strip().split("=", 1)
        if key != name:
            parts.append(f"{key}={value}")
    return "; ".join(parts) + "; sig=" + SIG


class ParseTest(unittest.TestCase):
    def test_parse_returns_fields_and_canonical(self) -> None:
        result = beacon.parse(GOOD)
        self.assertTrue(result["ok"])
        self.assertEqual(result["fields"]["seq"], "1381")
        self.assertEqual(result["h"], "Bgr-j6MAVxHF1UG7NmueSw")
        self.assertTrue(result["canonical"].endswith("h=Bgr-j6MAVxHF1UG7NmueSw"))
        self.assertNotIn("sig=", result["canonical"])

    def test_missing_field_is_rejected(self) -> None:
        with self.assertRaises(beacon.BeaconError) as caught:
            beacon.parse(without_field("light"))
        self.assertEqual(caught.exception.code, "BAD_RECORD")

    def test_duplicate_field_is_rejected(self) -> None:
        with self.assertRaises(beacon.BeaconError) as caught:
            beacon.parse(GOOD + "; v=h3")
        self.assertEqual(caught.exception.code, "BAD_RECORD")


class CheckTest(unittest.TestCase):
    def test_good_record_proceeds(self) -> None:
        result = beacon.check(GOOD, now=NOW)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["action"], "PROCEED")

    def test_expired_record_aborts_stale(self) -> None:
        result = beacon.check(GOOD, now=1797164136)
        self.assertFalse(result["ok"])
        self.assertEqual(result["action"], "ABORT_STALE")
        self.assertEqual(result["reason"], "EXPIRED")

    def test_fixed_red_is_heave_to(self) -> None:
        result = beacon.check(with_field("light", "FR"), now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(result["action"], "HEAVE_TO")

    def test_unknown_light_is_rejected(self) -> None:
        result = beacon.check(with_field("light", "ZZ"), now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(result["action"], "REJECT_UNVERIFIED")
        self.assertEqual(result["reason"], "UNKNOWN_LIGHT")

    def test_bad_range_and_use_are_out_of_range(self) -> None:
        for name, value in (("range", "admin"), ("use", "write"), ("map", "lat/02")):
            with self.subTest(field=name):
                result = beacon.check(with_field(name, value), now=NOW)
                self.assertFalse(result["ok"])
                self.assertEqual(result["action"], "OUT_OF_RANGE")

    def test_bad_hash_length_is_rejected(self) -> None:
        result = beacon.check(with_field("h", "abc"), now=NOW)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "BAD_HASH")

    def test_short_hash_is_accepted(self) -> None:
        result = beacon.check(with_field("h", "abc123def456"), now=NOW)
        self.assertTrue(result["ok"], result)


class SignatureTest(unittest.TestCase):
    def setUp(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl is required for the signature tests")
        self.temp = tempfile.TemporaryDirectory(prefix="beacon-test-")
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.key = self.folder / "key.pem"
        self.pub = self.folder / "pub.pem"
        self._run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)])
        self._run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.pub)])
        der = self._run(["openssl", "pkey", "-pubin", "-in", str(self.pub), "-outform", "DER"]).stdout
        self.public_key = base64.urlsafe_b64encode(der[-32:]).decode("ascii").rstrip("=")

    @staticmethod
    def _run(command: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(command, check=True, capture_output=True)

    def _sign(self, message: str) -> str:
        message_path = self.folder / "message.bin"
        signature_path = self.folder / "signature.bin"
        message_path.write_bytes(message.encode("utf-8"))
        self._run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(self.key),
                "-rawin",
                "-in",
                str(message_path),
                "-out",
                str(signature_path),
            ]
        )
        return base64.urlsafe_b64encode(signature_path.read_bytes()).decode("ascii").rstrip("=")

    def test_valid_signature_verifies(self) -> None:
        canonical = beacon.parse(GOOD)["canonical"]
        signature = self._sign(canonical)
        result = beacon.verify(BASE + "; sig=" + signature, self.public_key)
        self.assertTrue(result["ok"])
        self.assertIn(result["verifier"], {"cryptography", "openssl"})

    def test_invalid_signature_is_rejected(self) -> None:
        canonical = beacon.parse(GOOD)["canonical"]
        signature = base64.urlsafe_b64decode(self._sign(canonical) + "==")
        changed = bytearray(signature)
        changed[0] ^= 1
        bad = base64.urlsafe_b64encode(bytes(changed)).decode("ascii").rstrip("=")
        with self.assertRaises(beacon.BeaconError) as caught:
            beacon.verify(BASE + "; sig=" + bad, self.public_key)
        self.assertEqual(caught.exception.code, "BAD_SIGNATURE")


if __name__ == "__main__":
    unittest.main()
