"""Offline tests for scripts/verify.py. Keys are generated here; no network."""
import base64
import hashlib
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import verify  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # pragma: no cover
    Ed25519PrivateKey = None

NOW = 1_800_000_000


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography is needed to make test keys")
class BeaconVerify(unittest.TestCase):
    def setUp(self):
        self.sk = Ed25519PrivateKey.generate()
        raw_pub = self.sk.public_key().public_bytes_raw()
        self.keys = {"t1": b64u(raw_pub)}
        self.other = {"t2": b64u(Ed25519PrivateKey.generate().public_key().public_bytes_raw())}

    def make(self, light="GpFl3W", exp=NOW + 600, use="landfall", chart_light=None, sk=None):
        chart = {"character": {"light": chart_light or light, "period_s": 120, "range": "read",
                               "use": use, "map": "lat/01"},
                 "gate": {"seq": 42, "exp": exp}}
        raw = json.dumps(chart, separators=(",", ":")).encode()
        h = b64u(hashlib.sha256(raw).digest()[:16])
        body = f"v=h3; seq=42; exp={exp}; light={light}; period=120s; range=read; use={use}; map=lat/01; h={h}"
        sk = sk or self.sk
        txt = f"{body}; sig={b64u(sk.sign(body.encode()))}"
        return txt, raw, b64u(sk.sign(raw))

    def run_(self, txt, raw=None, sig=None, keys=None, record_only=False):
        return verify.run(txt, NOW, keys or self.keys, raw, sig, record_only, False)

    def test_good_record_and_chart_proceeds(self):
        r = self.run_(*self.make())
        self.assertEqual((r["ok"], r["action"]), (True, "PROCEED"))
        self.assertEqual(r["checks"], ["grammar", "values", "record_sig", "live", "chart"])

    def test_record_only_is_not_a_go(self):
        txt, _, _ = self.make()
        r = self.run_(txt, record_only=True)
        self.assertEqual(r["action"], "RECORD_OK")

    def test_missing_chart_heaves_to(self):
        txt, _, _ = self.make()
        self.assertEqual(self.run_(txt)["action"], "HEAVE_TO")

    def test_expired_is_stale(self):
        self.assertEqual(self.run_(*self.make(exp=NOW))["action"], "ABORT_STALE")

    def test_signed_fr_heaves_to(self):
        self.assertEqual(self.run_(*self.make(light="FR"))["action"], "HEAVE_TO")

    def test_forged_fr_reads_unverified(self):
        forger = Ed25519PrivateKey.generate()
        r = self.run_(*self.make(light="FR", exp=NOW - 1, sk=forger))
        self.assertEqual(r["action"], "REJECT_UNVERIFIED")

    def test_wrong_key_rejected(self):
        r = self.run_(*self.make(), keys=self.other)
        self.assertEqual(r["action"], "REJECT_UNVERIFIED")

    def test_tampered_field_rejected(self):
        txt, raw, sig = self.make()
        r = self.run_(txt.replace("range=read", "range=mesh"), raw, sig)
        self.assertEqual(r["action"], "REJECT_UNVERIFIED")

    def test_no_space_canonical_is_not_accepted(self):
        txt, raw, sig = self.make()
        body = txt.rpartition("; sig=")[0].replace("; ", ";")
        forged = f"{txt.rpartition('; sig=')[0]}; sig={b64u(self.sk.sign(body.encode()))}"
        self.assertEqual(self.run_(forged, raw, sig)["action"], "REJECT_UNVERIFIED")

    def test_unknown_use_out_of_range(self):
        self.assertEqual(self.run_(*self.make(use="exfil"))["action"], "OUT_OF_RANGE")

    def test_field_after_sig_rejected(self):
        txt, raw, sig = self.make()
        self.assertEqual(self.run_(txt + "; x=1", raw, sig)["action"], "REJECT_UNVERIFIED")

    def test_reordered_fields_rejected(self):
        txt, raw, sig = self.make()
        bad = txt.replace("v=h3; seq=42", "seq=42; v=h3")
        self.assertEqual(self.run_(bad, raw, sig)["action"], "REJECT_UNVERIFIED")

    def test_chart_hash_mismatch(self):
        txt, raw, sig = self.make()
        self.assertEqual(self.run_(txt, raw + b" ", sig)["action"], "REJECT_UNVERIFIED")

    def test_chart_binding_mismatch(self):
        txt, raw, sig = self.make(chart_light="IsoW")
        r = self.run_(txt, raw, sig)
        self.assertEqual(r["action"], "REJECT_UNVERIFIED")
        self.assertIn("bind", r["reason"])

    def test_cli_exit_codes(self):
        txt, _, _ = self.make()
        args = ["record", txt, "--record-only", "--now", str(NOW), "--key", f"t1={self.keys['t1']}"]
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(verify.main(args), 0)
        self.assertEqual(json.loads(out.getvalue())["action"], "RECORD_OK")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(verify.main(["record", txt, "--now", str(NOW)]), 1)
        self.assertEqual(verify.main(["bogus"]), 2)


class PinnedKeys(unittest.TestCase):
    def test_pinned_keys_are_32_bytes(self):
        for kid, key in verify.PINNED_KEYS.items():
            self.assertEqual(len(verify.b64u_decode(key)), 32, kid)


if __name__ == "__main__":
    unittest.main()
