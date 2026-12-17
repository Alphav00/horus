"""Offline tests for scripts/submit.py. A throwaway key is generated per test."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import submit  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

PAYLOAD = {
    "classification": "spec_delta",
    "title": "Beacon Contract replaces bloK as primary",
    "delta_markdown": "The library doc is now horus.contract/v1; bloK is a dialect.",
    "evidence_receipts": ["sha256_12:0123456789ab"],
    "pruning_hint": None,
}


class Submit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.key = Ed25519PrivateKey.generate()
        kf = self.dir / "seat.pem"
        kf.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        self.env_patch = {"DROP_SIGNING_KEY_FILE": str(kf)}
        os.environ.update(self.env_patch)
        self.pub = submit.b64u(self.key.public_key().public_bytes_raw())
        self.pem_text = kf.read_text()

    def tearDown(self):
        os.environ.pop("DROP_SIGNING_KEY_FILE", None)
        self.tmp.cleanup()

    def build(self, payload=PAYLOAD, key_id="thor-spark-01", extra=()):
        p = self.dir / "payload.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        args = ["build", "--payload", str(p), "--seq", "1382", "--light", "GpFl3W", "--agent-id", "THOR-SPK-001",
                "--role", "Builder", "--model-seat", "Claude Opus", "--key-id", key_id,
                "--queue", "STAGING_spark_audit_hbb.md", "--iat", "2026-12-17T00:00:00Z",
                "--outbox", str(self.dir / "outbox"), *extra]
        with redirect_stdout(io.StringIO()) as out:
            code = submit.main(args)
        return code, json.loads(out.getvalue())

    def test_build_writes_verified_envelope(self):
        code, r = self.build()
        self.assertEqual((code, r["status"], r["written"]), (0, "WRITTEN", "new"))
        env = json.loads(Path(r["path"]).read_text())
        self.assertEqual(env["drop_id"], env["payload_sha256"][:12])
        self.assertEqual(len(env["seat_attestation"]["signature"]), 86)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(submit.main(["verify", r["path"], "--public-key", self.pub]), 0)
        self.assertEqual(json.loads(out.getvalue())["status"], "VERIFIED")

    def test_rebuild_is_idempotent(self):
        self.build()
        code, r = self.build()
        self.assertEqual((code, r["written"]), (0, "unchanged"))

    def test_same_drop_id_different_bytes_refused(self):
        _, r = self.build()
        code, r2 = self.build(extra=["--ttl", "3600"])
        self.assertEqual((code, r2["status"]), (1, "REFUSED"))
        self.assertIn("not overwritten", r2["reason"])

    def test_chart_keys_refused(self):
        for kid in ("k1", "K2"):
            code, r = self.build(key_id=kid)
            self.assertEqual(code, 1, kid)

    def test_html_entity_refused(self):
        code, r = self.build(dict(PAYLOAD, delta_markdown="fish &amp; chips are inert data"))
        self.assertEqual(code, 1)
        self.assertIn("ZP-06", r["reason"])

    def test_placeholder_refused(self):
        code, r = self.build(dict(PAYLOAD, delta_markdown="Owner is " + "{{" + "OWNER}} for this note"))
        self.assertIn("ZP-01", r["reason"])

    def test_secret_refused(self):
        code, r = self.build(dict(PAYLOAD, delta_markdown="token ghp_" + "a" * 36))
        self.assertEqual(code, 1)
        self.assertIn("credential", r["reason"])

    def test_schema_violation_refused(self):
        code, r = self.build(dict(PAYLOAD, classification="gossip"))
        self.assertEqual(code, 1)
        self.assertIn("schema", r["reason"])

    def test_tampered_payload_fails_verify(self):
        _, r = self.build()
        env = json.loads(Path(r["path"]).read_text())
        env["draft_payload"]["title"] = "Beacon Contract replaces bloK entirely"
        bad = self.dir / "bad.json"
        bad.write_text(json.dumps(env))
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(submit.main(["verify", str(bad), "--public-key", self.pub]), 1)
        self.assertIn("payload_sha256", out.getvalue())

    def test_wrong_key_fails_verify(self):
        _, r = self.build()
        other = submit.b64u(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(submit.main(["verify", r["path"], "--public-key", other]), 1)
        self.assertIn("signature", out.getvalue())

    def test_key_never_printed(self):
        _, r = self.build()
        blob = json.dumps(r) + Path(r["path"]).read_text()
        body = "".join(self.pem_text.splitlines()[1:-1])
        self.assertNotIn(body, blob)
        self.assertNotIn("PRIVATE KEY", blob)

    def test_missing_key_is_config_error(self):
        os.environ.pop("DROP_SIGNING_KEY_FILE")
        p = self.dir / "payload.json"
        p.write_text(json.dumps(PAYLOAD))
        code = submit.main(["build", "--payload", str(p), "--seq", "1", "--light", "IsoW", "--agent-id", "THOR-SPK-001",
                            "--role", "Builder", "--model-seat", "Claude", "--key-id", "thor-spark-01",
                            "--queue", "STAGING_synthesis_thu.md", "--outbox", str(self.dir / "o")])
        self.assertEqual(code, 2)

    def test_jcs_matches_node_reference_shape(self):
        self.assertEqual(submit.jcs({"b": 1, "a": [True, None, "x\u00e9"]}), '{"a":[true,null,"x\u00e9"],"b":1}')


if __name__ == "__main__":
    unittest.main()
