"""Local tests for swarm_read.read_swarm (SW-1). No network, no vault.

Run:  python3 -m unittest -v test_swarm_read.py
"""
import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import horus_signer as hs
import swarm_read as sr

NOW = 1_800_000_000
HORUS_SEQ = 1184


class Reader(unittest.TestCase):
    def setUp(self):
        self.swarm_key = Ed25519PrivateKey.generate()
        self.horus_key = Ed25519PrivateKey.generate()
        self.swarm_pubs = [self.swarm_key.public_key()]
        self.horus_pubs = [self.horus_key.public_key()]
        self.horus_txt = self.sign(self.horus_key, f"v=h3; seq={HORUS_SEQ}; exp={NOW + 3000}; light=GpFl3W; "
                                   "period=120s; range=read; use=landfall; map=lat/01; h=" + "A" * 22)

    @staticmethod
    def sign(key, body):
        return f"{body}; sig={hs.b64u(key.sign(body.encode('ascii')))}"

    def swarm(self, exp=NOW + 1800, beacon=HORUS_SEQ, light="GpFl3W", task="none", h=sr.EMPTY_BOARD_H,
              seq=7, key=None):
        body = f"v=sw1; seq={seq}; exp={exp}; light={light}; beacon={beacon}; task={task}; h={h}"
        return self.sign(key or self.swarm_key, body)

    def read(self, txt, now=NOW, **kw):
        args = dict(swarm_answers=[txt], swarm_ad=True, horus_answers=[self.horus_txt], horus_ad=True,
                    swarm_pubs=self.swarm_pubs, horus_pubs=self.horus_pubs, now=now)
        args.update(kw)
        return sr.read_swarm(**args)

    # ---- the four cases SW-1 asks for ------------------------------------
    def test_fresh_record_is_standby(self):
        out = self.read(self.swarm())
        self.assertEqual((out["state"], out["code"]), ("STANDBY", None))
        self.assertEqual(out["lag"], 0)

    def test_expired_record_aborts_stale(self):
        exp = NOW - 1
        out = self.read(self.swarm(exp=exp))
        self.assertEqual((out["state"], out["code"]), ("STALE", sr.ABORT_STALE))
        for k in ("seq", "exp", "now", "beacon", "horus_seq", "lag"):
            self.assertIn(k, out)                      # spec 0.2: never silent

    def test_exp_equal_to_now_is_stale(self):
        out = self.read(self.swarm(exp=NOW))          # strict now < exp, no grace
        self.assertEqual(out["code"], sr.ABORT_STALE)

    def test_lagging_beacon_aborts_stale(self):
        out = self.read(self.swarm(beacon=HORUS_SEQ - 4))
        self.assertEqual((out["state"], out["code"], out["lag"]), ("STALE", sr.ABORT_STALE, 4))

    def test_lag_of_exactly_three_is_fresh(self):
        out = self.read(self.swarm(beacon=HORUS_SEQ - 3))
        self.assertEqual((out["state"], out["lag"]), ("STANDBY", 3))

    def test_future_beacon_aborts_stale(self):
        out = self.read(self.swarm(beacon=HORUS_SEQ + 1))
        self.assertEqual((out["state"], out["code"], out["lag"]), ("STALE", sr.ABORT_STALE, -1))

    def test_live_audit_case_779_beats_and_16_days(self):
        # HOL-344 F1/F2: exp passed 16.5 days ago and beacon=405 vs _horus 1184.
        out = self.read(self.swarm(exp=NOW - 1_425_600, beacon=405))
        self.assertEqual(out["code"], sr.ABORT_STALE)
        self.assertIn("expired", out["reason"])
        self.assertIn("779 beats", out["reason"])

    # ---- fail order ----------------------------------------------------------
    def test_bad_signature_on_stale_record_is_unverified_first(self):
        forged = self.swarm(exp=NOW - 10, key=Ed25519PrivateKey.generate())
        self.assertEqual(self.read(forged)["code"], sr.REJECT_UNVERIFIED)

    def test_forged_fr_reads_unverified_not_dark(self):
        forged = self.swarm(light="FR", key=Ed25519PrivateKey.generate())
        self.assertEqual(self.read(forged)["state"], "UNVERIFIED")

    def test_stale_fr_reports_stale_and_alerts_chi(self):
        out = self.read(self.swarm(exp=NOW - 10, light="FR"))
        self.assertEqual((out["state"], out["code"], out["alert_chi"]), ("STALE", sr.ABORT_STALE, True))

    def test_stale_without_fr_does_not_alert(self):
        self.assertFalse(self.read(self.swarm(exp=NOW - 10))["alert_chi"])

    def test_fresh_fr_heaves_to(self):
        out = self.read(self.swarm(light="FR"))
        self.assertEqual((out["state"], out["code"], out["alert_chi"]), ("DARK", sr.HEAVE_TO, True))

    def test_peer_light_disagreement_heaves_to(self):
        out = self.read(self.swarm(seq=7), peer_lights=[(7, "IsoW")])
        self.assertEqual(out["code"], sr.HEAVE_TO)
        self.assertEqual(self.read(self.swarm(seq=7), peer_lights=[(6, "IsoW")])["code"], None)

    # ---- UNVERIFIED triggers -------------------------------------------------
    def test_unverified_cases(self):
        good = self.swarm()
        cases = {
            "no answer": dict(swarm_answers=[]),
            "two answers": dict(swarm_answers=[good, good]),
            "AD false": dict(swarm_ad=False),
            "empty": dict(swarm_answers=[""]),
            "old v0.3 format": dict(swarm_answers=[self.sign(self.swarm_key,
                "v=sw1; seq=1; exp=1795373421; beacon=405; tasks=none; map=lat/01; h=" + sr.EMPTY_BOARD_H)]),
            "_horus AD false": dict(horus_ad=False),
            "_horus missing": dict(horus_answers=[]),
            "_horus forged": dict(horus_answers=[self.horus_txt.replace("seq=1184", "seq=1185")]),
            # audit finding (Gemini, PR 5): a sig of length 1 mod 4 must not raise
            "_horus sig 85 chars": dict(horus_answers=[self.horus_txt.rpartition("; sig=")[0] + "; sig=" + "A" * 85]),
            "_horus sig 1 char": dict(horus_answers=[self.horus_txt.rpartition("; sig=")[0] + "; sig=A"]),
            "_horus sig not base64": dict(horus_answers=[self.horus_txt.rpartition("; sig=")[0] + "; sig=" + "*" * 86]),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                self.assertEqual(self.read(good, **kw)["code"], sr.REJECT_UNVERIFIED)

    def test_board_hash(self):
        board = b'[{"id":"w1"}]'
        h = hs.b64u(hashlib.sha256(board).digest()[:16])
        txt = self.swarm(task="b1", h=h)
        self.assertEqual(self.read(txt, board_bytes=board)["state"], "LIVE")
        self.assertEqual(self.read(txt, board_bytes=board + b" ")["code"], sr.REJECT_UNVERIFIED)
        self.assertEqual(self.read(txt)["code"], sr.REJECT_UNVERIFIED)
        # a bad board is UNVERIFIED even when the record is also expired
        self.assertEqual(self.read(self.swarm(task="b1", h=h, exp=NOW - 1))["code"], sr.REJECT_UNVERIFIED)

    def test_task_none_requires_empty_board_hash(self):
        self.assertEqual(self.read(self.swarm(h="A" * 22))["code"], sr.REJECT_UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
