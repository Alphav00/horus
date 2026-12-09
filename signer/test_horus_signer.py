"""Local tests for horus_signer.py. No network, no vault, no Cloudflare.

Run:  python3 -m unittest -v test_horus_signer.py
"""
import json
import os
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import horus_signer as hs

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "chart.template.json"), encoding="utf-8") as fh:
    TEMPLATE = json.load(fh)
hs.log = lambda msg: None                                  # keep test output quiet
PROTOCOL = "1. OBSERVE 2. VERIFY GATE 3. ALIGN 4. NAVIGATE (test stand-in)"


class FakeAPI:
    """Stands in for Cloudflare KV + DNS and records every call in order."""

    def __init__(self):
        self.kv, self.ttl, self.calls = {}, {}, []
        self.txt, self.txt_ttl, self.creates, self.patches = None, None, 0, 0

    def kv_put(self, key, value, ttl=None):
        self.calls.append(("kv_put", key))
        self.kv[key], self.ttl[key] = value, ttl

    def kv_get(self, key):
        v = self.kv.get(key)
        return v.decode() if isinstance(v, bytes) else v

    def kv_list(self, prefix):
        self.calls.append(("kv_list", prefix))
        return sorted(k for k in self.kv if k.startswith(prefix))

    def txt_upsert(self, name, txt, ttl):
        self.calls.append(("txt", name))
        if self.txt is None:
            self.creates += 1
        else:
            self.patches += 1
        self.txt, self.txt_ttl = txt, ttl


class FakeHttp:
    """Serves the Worker's routes from FakeAPI.kv. `up=False` = origin down."""

    def __init__(self, api):
        self.api, self.up, self.corrupt, self.gets = api, True, False, 0

    def get(self, url):
        self.gets += 1
        if not self.up:
            raise OSError("origin down")
        path = url.replace(hs.ORIGIN, "")
        if path == "/.well-known/horus.json":
            v = self.api.kv.get("alias")
        else:
            seq, _, tail = path.rsplit("/", 1)[-1].partition(".json")
            v = self.api.kv.get(f"epoch:{seq}:{'sig' if tail == '.sig' else 'json'}")
        if v is None:
            return 404, b""
        return 200, (v + b" " if self.corrupt and path.endswith(".json") else v)


class Base(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.next = Ed25519PrivateKey.generate()
        self.pubs = [self.key.public_key(), self.next.public_key()]
        self.api = FakeAPI()
        self.http = FakeHttp(self.api)
        self.now = 1_800_000_000
        self.ctl = hs.Controller(self.api, self.http, self.key.sign, self.pubs, TEMPLATE, PROTOCOL,
                                 clock=lambda: self.now, sleep=lambda s: None)
        self.st = dict(hs.NEW_STATE)

    def tick(self, advance=120):
        self.now += advance
        self.st = self.ctl.tick(self.st)
        return self.st

    def first_epoch(self):
        self.st = self.ctl.tick(self.st)
        return self.st

    def add_sighting(self, agent, ph, ok=False, age=10):
        bucket = self.now // hs.WINDOW_S
        self.api.kv[f"s:{bucket}:{agent}"] = json.dumps(
            {"ok": ok, "seq": self.st["seq"], "node": "datum", "latency_ms": 5, "ph": ph, "ts": self.now - age})


class TxtBudget(Base):
    def test_ceiling_widths_are_218_bytes(self):
        st = dict(self.st, seq=999999, exp=9999999999, light="GpFl3W", period_s=9999,
                  range="mesh", use="landfall", map="lat/0123")
        txt = hs.build_txt(st, "A" * 22, self.key.sign)
        self.assertEqual(len(txt.encode("ascii")), 218)
        self.assertLessEqual(len(txt), hs.TXT_MAX)

    def test_epoch_one_fits_and_field_order_is_fixed(self):
        st = self.first_epoch()
        self.assertLessEqual(len(self.api.txt.encode("ascii")), 220)
        self.assertEqual([p.split("=")[0] for p in self.api.txt.split("; ")],
                         ["v", "seq", "exp", "light", "period", "range", "use", "map", "h", "sig"])
        self.assertEqual(self.api.txt_ttl, st["period_s"])

    def test_wide_or_malformed_field_is_refused(self):
        for bad in ({"light": "TOOLONG7"}, {"use": "bad;use"}, {"range": "a b"}, {"seq": 1234567}):
            with self.assertRaises(hs.PublishError):
                hs.build_txt(dict(self.st, exp=self.now, **bad), "A" * 22, self.key.sign)


class Signatures(Base):
    def test_h_and_both_signatures_verify(self):
        st = self.first_epoch()
        raw, sig = self.api.kv["epoch:1:json"], self.api.kv["epoch:1:sig"].decode()
        f = hs.parse_txt(self.api.txt)
        self.assertEqual(f["h"], hs.chart_hash(raw))
        self.assertEqual(len(f["h"]), 22)
        self.assertEqual(len(sig), 86)
        self.assertTrue(hs.verify_txt(self.api.txt, self.pubs))
        self.assertTrue(hs.verify_any(self.pubs, hs.b64u_decode(sig), raw))
        chart = json.loads(raw)
        self.assertEqual(chart["gate"]["seq"], int(f["seq"]))
        self.assertEqual(chart["gate"]["exp"], int(f["exp"]))
        self.assertEqual(chart["gate"]["exp"], self.now + hs.MAX_EXP_S)
        self.assertEqual(f"{chart['character']['period_s']}s", f["period"])
        self.assertEqual(st["h"], f["h"])

    def test_tampered_txt_or_chart_fails(self):
        self.first_epoch()
        self.assertFalse(hs.verify_txt(self.api.txt.replace("light=GpFl3W", "light=FR"), self.pubs))
        raw = self.api.kv["epoch:1:json"]
        self.assertNotEqual(hs.chart_hash(raw + b" "), hs.parse_txt(self.api.txt)["h"])
        self.assertFalse(hs.verify_any(self.pubs, hs.b64u_decode(self.api.kv["epoch:1:sig"].decode()), raw + b" "))

    def test_record_signed_by_next_key_verifies(self):
        self.ctl.sign = self.next.sign
        self.first_epoch()
        self.assertTrue(hs.verify_txt(self.api.txt, self.pubs))

    def test_unpinned_key_is_refused_before_any_write(self):
        self.ctl.sign = Ed25519PrivateKey.generate().sign
        with self.assertRaises(hs.PublishError):
            self.first_epoch()
        self.assertEqual(self.api.calls, [])

    def test_placeholder_in_chart_is_never_signed(self):
        self.ctl.client_protocol = "pinned keys: {HORUS_PUBKEYS}"
        with self.assertRaises(hs.PublishError):
            self.first_epoch()
        self.assertEqual(self.api.calls, [])


class PublishOrder(Base):
    def test_order_create_then_patch(self):
        self.first_epoch()
        self.assertEqual(self.api.calls, [("kv_put", "epoch:1:json"), ("kv_put", "epoch:1:sig"),
                                          ("txt", hs.TXT_NAME), ("kv_put", "alias")])
        self.assertEqual((self.api.creates, self.api.patches), (1, 0))
        self.tick(hs.HEARTBEAT_S)
        self.assertEqual((self.api.creates, self.api.patches), (1, 1))

    def test_failed_external_check_writes_no_txt(self):
        self.http.corrupt = True
        with self.assertRaises(hs.PublishError):
            self.first_epoch()
        self.assertIsNone(self.api.txt)
        self.assertNotIn("alias", self.api.kv)
        self.assertEqual(self.st["seq"], 0)


class Quorum(Base):
    def setUp(self):
        super().setUp()
        self.first_epoch()

    def test_one_agent_spamming_does_not_probe(self):
        for bucket_shift in range(3):                       # same agent, many reports
            self.api.kv[f"s:{self.now // 300 - bucket_shift}:spam"] = json.dumps(
                {"ok": False, "ph": f"p{bucket_shift}", "ts": self.now})
        before = self.http.gets
        st = self.tick(300)
        self.assertEqual(self.http.gets, before)
        self.assertEqual(st["light"], "GpFl3W")

    def test_three_agents_one_prefix_does_not_probe(self):
        self.now += 290
        for a in ("a1", "a2", "a3"):
            self.add_sighting(a, "same")
        before = self.http.gets
        self.tick(10)
        self.assertEqual(self.http.gets, before)

    def test_ok_or_stale_sightings_do_not_count(self):
        self.now += 290
        self.add_sighting("a1", "p1", ok=True)
        self.add_sighting("a2", "p2", age=400)
        self.add_sighting("a3", "p3")
        before = self.http.gets
        self.tick(10)
        self.assertEqual(self.http.gets, before)

    def test_quorum_with_healthy_origin_probes_and_keeps_light(self):
        self.now += 290
        for a, p in (("a1", "p1"), ("a2", "p1"), ("a3", "p2")):
            self.add_sighting(a, p)
        before, seq = self.http.gets, self.st["seq"]
        st = self.tick(10)
        self.assertEqual(self.http.gets, before + 1)
        self.assertEqual((st["light"], st["seq"], st["fail_streak"]), ("GpFl3W", seq, 0))


class FixedRed(Base):
    def go_red(self):
        self.first_epoch()
        self.now += 290
        for a, p in (("a1", "p1"), ("a2", "p1"), ("a3", "p2")):
            self.add_sighting(a, p)
        self.http.up = False
        st = self.tick(10)                                  # quorum -> failed probe 1
        self.assertEqual((st["light"], st["fail_streak"]), ("GpFl3W", 1))
        return self.tick(120)                               # failed probe 2 -> FR

    def test_fr_after_two_failed_probes_without_cooldown(self):
        st = self.go_red()
        self.assertEqual((st["light"], st["prior_light"], st["seq"]), ("FR", "GpFl3W", 2))
        self.assertEqual(hs.parse_txt(self.api.txt)["light"], "FR")
        self.assertEqual(st["last_write"], self.now)
        self.assertTrue(hs.verify_txt(self.api.txt, self.pubs))

    def test_fr_write_ignores_the_cooldown(self):
        self.first_epoch()
        self.now += 290
        for a, p in (("a1", "p1"), ("a2", "p1"), ("a3", "p2")):
            self.add_sighting(a, p)
        self.http.up = False
        self.tick(10)
        self.st["last_write"] = self.now + 110             # a write 10 s before the next tick
        st = self.tick(120)
        self.assertEqual((st["light"], st["last_write"]), ("FR", self.now))

    def test_fr_heals_with_zero_sightings(self):
        self.go_red()
        for k in [k for k in self.api.kv if k.startswith("s:")]:
            del self.api.kv[k]                              # no sightings at all
        self.assertEqual(self.tick(120)["light"], "FR")     # still down
        self.http.up = True
        self.api.kv["alias"] = self.api.kv["epoch:2:json"]
        self.assertEqual(self.tick(120)["ok_streak"], 1)    # healthy probe 1
        st = self.tick(120)                                 # healthy probe 2 + cooldown passed
        self.assertEqual((st["light"], st["seq"], st["ok_streak"]), ("GpFl3W", 3, 0))
        self.assertEqual(hs.parse_txt(self.api.txt)["light"], "GpFl3W")

    def test_recovery_waits_for_cooldown(self):
        self.go_red()
        self.http.up = True
        self.api.kv["alias"] = self.api.kv["epoch:2:json"]
        self.tick(60)                                       # healthy 1, 60 s after the FR write
        st = self.tick(60)                                  # healthy 2, only 120 s after
        self.assertEqual((st["light"], st["ok_streak"]), ("FR", 2))
        self.assertEqual(self.tick(120)["light"], "GpFl3W")  # 240 s after: restored

    def test_one_failed_probe_then_healthy_stays_green(self):
        self.first_epoch()
        self.now += 290
        for a, p in (("a1", "p1"), ("a2", "p1"), ("a3", "p2")):
            self.add_sighting(a, p)
        self.http.up = False
        self.tick(10)
        self.http.up = True
        st = self.tick(120)
        self.assertEqual((st["light"], st["fail_streak"], st["seq"]), ("GpFl3W", 0, 1))


class HeartbeatAndRollover(Base):
    def test_quiet_beacon_gets_a_heartbeat_epoch(self):
        first = self.first_epoch()
        for _ in range(14):
            self.tick(120)                                  # 1680 s: nothing yet
        self.assertEqual(self.st["seq"], 1)
        st = self.tick(120)                                 # 1800 s
        self.assertEqual((st["seq"], st["action_seq"]), (2, first["action_seq"]))
        self.assertEqual(json.loads(self.api.kv["epoch:2:json"])["gate"]["action_seq"], 0)
        self.assertGreater(int(hs.parse_txt(self.api.txt)["exp"]), self.now)

    def test_never_expires_over_a_quiet_day(self):
        self.first_epoch()
        for _ in range(720):
            self.tick(120)
            self.assertGreater(self.st["exp"], self.now + hs.CLOCK_SKEW_S + self.st["period_s"])

    def test_previous_epoch_stays_available_after_rollover(self):
        self.first_epoch()
        self.tick(hs.HEARTBEAT_S)
        for key in ("epoch:1:json", "epoch:1:sig", "epoch:2:json", "epoch:2:sig"):
            self.assertIn(key, self.api.kv)
        need = hs.HEARTBEAT_S + max(240, 2 * self.st["period_s"])
        self.assertGreaterEqual(self.api.ttl["epoch:1:json"], need)
        self.assertGreaterEqual(self.api.ttl["epoch:1:sig"], need)
        self.assertIsNone(self.api.ttl["alias"])
        self.assertFalse(any(c[0] == "kv_delete" for c in self.api.calls))


class Clamp(unittest.TestCase):
    def test_period_bounds(self):
        self.assertEqual(hs.clamp_period(1000), 900)
        self.assertEqual(hs.clamp_period(10), 60)
        self.assertEqual(hs.clamp_period(120), 120)
        self.assertLessEqual(2 * 900, hs.HEARTBEAT_S)
        self.assertLessEqual(hs.HEARTBEAT_S, hs.MAX_EXP_S - 900 - hs.CLOCK_SKEW_S)




class GateHardening(unittest.TestCase):
    def test_expanded_placeholder_patterns_rejected(self):
        for bad in ('<INSERT_KEY>', '[TBD]', 'TBD', 'FIXME'):
            self.assertEqual(hs.load_zp().first_violation(bad)[0], 'ZP-01')

    def test_signer_uses_shared_zp_table(self):
        for bad, rule in (('stub...', 'ZP-02'), ('\ufeffx', 'ZP-05'), ('a &amp; b', 'ZP-06')):
            self.assertEqual(hs.load_zp().first_violation(bad)[0], rule)
        self.assertIsNone(hs.load_zp().first_violation('{"seq":1,"light":"GpFl3W"}'))

    def test_missing_zp_refuses_to_sign_but_import_works(self):
        import importlib, sys as _sys
        from unittest import mock
        with mock.patch.dict(_sys.modules, {'zp': None}):
            with self.assertRaises(hs.PublishError):
                hs.load_zp()
        self.assertTrue(hasattr(importlib.import_module('horus_signer'), 'verify_txt'))

    def test_write_audit_receipt_persists_sha256_12(self):
        import tempfile, os, json
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            st_path = os.path.join(td, 'state.json')
            rec = hs.write_audit_receipt(st_path, {'schema_version': 1, 'action': 'signer:tick', 'seq': 1, 'preapproved': True})
            self.assertEqual(len(rec['sha256_12']), 12)
            lines = Path(os.path.join(td, 'audit_receipts.jsonl')).read_text(encoding='utf-8').strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])['sha256_12'], rec['sha256_12'])

    def test_defer_verify_sets_pending_without_sleeping(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import copy
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key()
        api = type('A', (), {'kv': {}, 'kv_put': lambda self, k, v, ttl=None: self.kv.update({k: v}), 'txt_upsert': lambda self, n, t, ttl: None})()
        http = type('H', (), {'get': lambda self, u: (503, b'')})()
        sleeps = []
        with open('/tmp/horus-repo/signer/chart.template.json', encoding='utf-8') as fh:
            tmpl = json.load(fh)
        ctl = hs.Controller(api, http, sk.sign, [pk], tmpl, 'proto', clock=lambda: 1800000000, sleep=lambda x: sleeps.append(x), defer_verify=True)
        st = dict(hs.NEW_STATE)
        out = ctl.publish(st, 'GpFl3W', 'async test', verify=True)
        self.assertEqual(sleeps, [])
        self.assertEqual(out['pending_verify_seq'], 1)


if __name__ == "__main__":
    unittest.main()
