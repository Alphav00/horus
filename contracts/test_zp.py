"""ZP-01..06 fixtures: every fail/<RULE>*.ext fails exactly that rule, every pass/ file passes all."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import zp  # noqa: E402

FIX = Path(__file__).parent / "zp-fixtures"


class Fixtures(unittest.TestCase):
    def test_fail_fixtures_fail_only_their_rule(self):
        files = sorted((FIX / "fail").iterdir())
        self.assertEqual({f.name[:5] for f in files}, set(zp.RULE_IDS))
        for f in files:
            res = zp.evaluate(f.read_bytes().decode("utf-8"))
            failed = [r for r in zp.RULE_IDS if not res[r]["passed"]]
            self.assertEqual(failed, [f.name[:5]], f.name)

    def test_pass_fixtures_pass(self):
        for f in sorted((FIX / "pass").iterdir()):
            res = zp.evaluate(f.read_bytes().decode("utf-8"))
            self.assertEqual([r for r in zp.RULE_IDS if not res[r]["passed"]], [], f.name)

    def test_counts_match_schema_fields(self):
        res = zp.schema_checks(zp.evaluate("\ufeffa &amp; b &lt;"))
        self.assertEqual(res["utf8_bom_count"], 1)
        self.assertEqual(res["html_entity_count"], 2)
        self.assertEqual(set(res), set(zp.RULE_IDS) | {"utf8_bom_count", "html_entity_count"})
        self.assertNotIn("first", res["ZP-01"])

    def test_missing_table_fails_closed(self):
        with self.assertRaises(zp.ZpTableError):
            zp.load_rules(FIX / "no-such-table.json")


if __name__ == "__main__":
    unittest.main()
