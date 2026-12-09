"""Local tests for swarm_renew.py. No network, no vault, no Cloudflare.

Run:  python3 -m unittest -v test_swarm_renew.py
"""
import base64
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import horus_signer as hs
import swarm_renew as sr

KEY = Ed25519PrivateKey.generate()          # test-only key, generated per run
PUB = KEY.public_key()
NOW = 1796800695                             # 2026-12-09 07:18:15 UTC (audit time)


def record(seq=2, exp=NOW + 3000, light="GpFl3W", beacon=1184, task="none", h=sr.EMPTY_H, key=KEY):
    body = f"v=sw1; seq={seq}; exp={exp}; light={light}; beacon={beacon}; task={task}; h={h}"
    return f"{body}; sig={hs.b64u(key.sign(body.encode('ascii')))}"


def fields(**kw):
    return sr.parse_record(record(**kw), PUB)


class Constants(unittest.TestCase):
    def test_empty_h_is_hash_of_empty_board(self):
        self.assertEqual(hs.b64u(hashlib.sha256(b"[]").digest()[:16]), sr.EMPTY_H)

    def test_pinned_swarm_key_decodes(self):
        self.assertEqual(len(hs.b64u_decode(sr.SWARM_PUB_B64U)), 32)
        sr.swarm_pubkey()


class Parse(unittest.TestCase):
    def test_good_record_parses(self):
        f = fields()
        self.assertEqual((f["seq"], f["beacon"], f["task"]), (2, 1184, "none"))

    def test_bad_signature_is_held(self):
        other = Ed25519PrivateKey.generate()
        with self.assertRaises(sr.Held):
            sr.parse_record(record(key=other), PUB)

    def test_malformed_is_held(self):
        for bad in ("", "v=h3; seq=1", record().replace("task=none", "task=b")):
            with self.assertRaises(sr.Held):
                sr.parse_record(bad, PUB)


class Decide(unittest.TestCase):
    def test_audit_record_is_renewed_as_stale(self):
        # The live record found on 2026-12-09: exp 1795373421, beacon 405, _horus at 1184.
        due, reason = sr.decide(fields(exp=1795373421, beacon=405), NOW, 1184)
        self.assertTrue(due)
        self.assertIn("STALE: expired", reason)

    def test_expiry_boundary_is_now_ge_exp(self):
        self.assertTrue(sr.decide(fields(exp=NOW), NOW, 1184)[0])
        self.assertIn("STALE", sr.decide(fields(exp=NOW), NOW, 1184)[1])
        self.assertNotIn("expired", sr.decide(fields(exp=NOW + 1), NOW, 1184)[1])

    def test_lag_bound_is_three_beats(self):
        self.assertFalse(sr.decide(fields(beacon=1181), NOW, 1184)[0])        # lag 3: fresh
        due, reason = sr.decide(fields(beacon=1180), NOW, 1184)               # lag 4: stale
        self.assertTrue(due)
        self.assertIn("beacon lags 4", reason)

    def test_renews_on_the_beat_not_before(self):
        young = fields(exp=NOW + 3600 - 600)                                  # 600 s old
        self.assertFalse(sr.decide(young, NOW, 1184)[0])
        old = fields(exp=NOW + 3600 - 1795)                                   # within tick slack
        self.assertTrue(sr.decide(old, NOW, 1184)[0])

    def test_fr_is_never_renewed(self):
        with self.assertRaises(sr.Held):
            sr.decide(fields(light="FR", exp=NOW - 10), NOW, 1184)

    def test_board_record_is_held(self):
        with self.assertRaises(sr.Held):
            sr.decide(fields(task="b1", h="A" * 22), NOW, 1184)

    def test_beacon_ahead_of_horus_is_held(self):
        with self.assertRaises(sr.Held):
            sr.decide(fields(beacon=1185), NOW, 1184)


class Build(unittest.TestCase):
    def test_renewal_bumps_seq_and_keeps_light_and_task(self):
        for light in ("GpFl3W", "IsoW", "VQ", "OcW"):
            cur = fields(light=light, exp=1795373421, beacon=405)
            txt = sr.build_record(cur, NOW, 1184, KEY.sign)
            new = sr.parse_record(txt, PUB)
            self.assertEqual(new["seq"], 3)
            self.assertEqual(new["exp"], NOW + 3600)
            self.assertEqual(new["beacon"], 1184)
            self.assertEqual((new["light"], new["task"], new["h"]), (light, "none", sr.EMPTY_H))
            self.assertLessEqual(len(txt.encode("ascii")), sr.MAXB)

    def test_renewed_record_is_fresh_and_not_due(self):
        txt = sr.build_record(fields(exp=1795373421, beacon=405), NOW, 1184, KEY.sign)
        self.assertFalse(sr.decide(sr.parse_record(txt, PUB), NOW + 120, 1184)[0])

    def test_wide_record_is_held(self):
        cur = fields(seq=999999999, beacon=999999999)
        with self.assertRaises(sr.Held):
            sr.build_record(cur, NOW, 10 ** 60, KEY.sign)


class Gate(unittest.TestCase):
    def test_live_run_without_preapproval_writes_nothing(self):
        self.assertEqual(sr.main(["--non-interactive"]), 3)
        self.assertEqual(sr.main([]), 3)


class Receipt(unittest.TestCase):
    """First live tick (2026-12-09) wrote the record, then died on hs.write_audit_receipt,
    which the older deployed signer lacks. The renewer now writes its own receipt."""

    def test_receipt_written_without_signer_helper(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(hs, "write_audit_receipt", None, create=True):
            out = sr.write_receipt(os.path.join(d, "swarm-renew.json"), {"action": "swarm:renew", "seq": 3})
            with open(os.path.join(d, "audit_receipts.jsonl"), encoding="utf-8") as fh:
                line = json.loads(fh.read().strip())
        self.assertEqual(line["sha256_12"], out["sha256_12"])
        self.assertEqual(len(out["sha256_12"]), 12)

    def _live_tick(self, state):
        pem = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        api = mock.Mock()
        secrets = {"HORUS_SWARM_ED25519_PEM_B64": base64.b64encode(pem).decode(), "CF_HORUS_TOKEN": "x"}
        with mock.patch.object(sr, "LOCK", os.path.join(os.path.dirname(state), "lock")), \
             mock.patch.object(hs, "load_secrets", return_value=secrets), \
             mock.patch.object(hs, "CloudflareAPI", return_value=api, create=True), \
             mock.patch.object(sr, "live_horus_seq", return_value=1195), \
             mock.patch.object(sr, "current_record", return_value=record(exp=NOW - 10)), \
             mock.patch.object(sr, "swarm_pubkey", return_value=PUB), \
             mock.patch.object(sr.time, "time", return_value=NOW):
            rc = sr.main(["--non-interactive", "--preapproved", "--state", state])
        return rc, api

    def test_live_tick_writes_record_and_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            rc, api = self._live_tick(os.path.join(d, "swarm-renew.json"))
            self.assertTrue(os.path.exists(os.path.join(d, "audit_receipts.jsonl")))
        self.assertEqual(rc, 0)
        api.txt_upsert.assert_called_once()

    def test_receipt_failure_after_write_is_not_reported_as_nothing_written(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(sr, "write_receipt", side_effect=OSError):
            with mock.patch.object(hs, "log") as log:
                rc, api = self._live_tick(os.path.join(d, "swarm-renew.json"))
        self.assertEqual(rc, 4)
        api.txt_upsert.assert_called_once()
        said = " ".join(c.args[0] for c in log.call_args_list)
        self.assertIn("SWARM_RECEIPT_ERROR", said)
        self.assertNotIn("nothing assumed written", said)


if __name__ == "__main__":
    unittest.main()
