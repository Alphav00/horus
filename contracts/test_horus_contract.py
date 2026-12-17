"""Tests for contracts/check_horus_contract.py: the live contract passes, and each cross check bites."""
import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_horus_contract as chk  # noqa: E402

DOC = json.loads(chk.CONTRACT.read_text(encoding="utf-8"))


class HorusContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        shutil.copy(HERE / "CONTRACT.md", self.dir / "CONTRACT.md")

    def tearDown(self):
        self.tmp.cleanup()

    def run_with(self, doc, fix_summary=True):
        path = self.dir / "horus.contract.v1.json"
        raw = (json.dumps(doc, indent=2) + "\n").encode()
        path.write_bytes(raw)
        if fix_summary:
            md = (HERE / "CONTRACT.md").read_text(encoding="utf-8")
            md = md.replace(chk.sha256_12(chk.CONTRACT.read_bytes()), chk.sha256_12(raw))
            (self.dir / "CONTRACT.md").write_text(md, encoding="utf-8")
        return chk.check(path, chk.ROOT)

    def test_live_contract_passes(self):
        self.assertEqual(chk.check(chk.CONTRACT, chk.ROOT), [])
        self.assertEqual(chk.main([]), 0)

    def test_reserialised_copy_passes(self):
        self.assertEqual(self.run_with(copy.deepcopy(DOC)), [])

    def test_summary_parity(self):
        out = self.run_with(copy.deepcopy(DOC), fix_summary=False)
        self.assertTrue(any("sha256_12" in f for f in out))

    def test_schema_extra_key(self):
        doc = copy.deepcopy(DOC)
        doc["prompt_format"] = "xml"
        self.assertTrue(any(f.startswith("schema:") for f in self.run_with(doc)))

    def test_external_write_needs_go(self):
        doc = copy.deepcopy(DOC)
        doc["capabilities"][1].update(side_effects="external_write", needs_go=False)
        self.assertTrue(any(f.startswith("schema:") for f in self.run_with(doc)))

    def test_invariant_gap(self):
        doc = copy.deepcopy(DOC)
        del doc["invariants"][3]
        self.assertTrue(any("INV-01.." in f for f in self.run_with(doc)))

    def test_unknown_invariant_cited(self):
        doc = copy.deepcopy(DOC)
        doc["capabilities"][0]["invariants"].append("INV-99")
        self.assertTrue(any("INV-99" in f for f in self.run_with(doc)))

    def test_unknown_enforcer(self):
        doc = copy.deepcopy(DOC)
        doc["invariants"][0]["enforced_by"].append("vibes")
        self.assertTrue(any("vibes" in f for f in self.run_with(doc)))

    def test_missing_skill(self):
        doc = copy.deepcopy(DOC)
        doc["capabilities"][2]["skill"] = "skills/no-such-skill"
        self.assertTrue(any("SKILL.md missing" in f for f in self.run_with(doc)))

    def test_key_parity_with_beacon_verify(self):
        doc = copy.deepcopy(DOC)
        doc["keys"]["chart"][0]["public_b64u"] = "A" * 43
        self.assertTrue(any("PINNED_KEYS" in f for f in self.run_with(doc)))

    def test_chart_key_allowed_on_drop_path(self):
        doc = copy.deepcopy(DOC)
        doc["keys"]["forbidden_on_drop_path"] = ["k1"]
        self.assertTrue(any("k2" in f and "drop path" in f for f in self.run_with(doc)))

    def test_budget_parity_with_compact_handoff(self):
        doc = copy.deepcopy(DOC)
        doc["handoff_budget"]["green_below"] = 1000
        self.assertTrue(any("BANDS" in f for f in self.run_with(doc)))

    def test_zp_hygiene(self):
        doc = copy.deepcopy(DOC)
        doc["invariants"][0]["rule"] = "Fail closed &amp; stop."
        self.assertTrue(any("ZP-06" in f for f in self.run_with(doc)))


if __name__ == "__main__":
    unittest.main()
