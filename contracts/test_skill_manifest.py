"""HorusSkillManifest fixtures: every valid example passes, every invalid example fails."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_skill_manifest as c  # noqa: E402

EX = Path(__file__).parent / "examples" / "skill-manifest"


class Fixtures(unittest.TestCase):
    def setUp(self):
        self.validator = c.StrictValidator(c.load_schema())

    def errors(self, name):
        return c.errors_for(json.loads((EX / name).read_text(encoding="utf-8")), self.validator)

    def test_valid_examples_pass(self):
        for path in sorted((EX / "valid").glob("*.json")):
            self.assertEqual(c.check_file(path, self.validator), [], path.name)

    def test_invalid_examples_fail(self):
        for path in sorted((EX / "invalid").glob("*.json")):
            self.assertTrue(c.check_file(path, self.validator), path.name)

    def test_duplicate_path_is_named(self):
        errs = self.errors("invalid/duplicate-path.json")
        self.assertTrue(any("duplicate path" in e for e in errs), errs)

    def test_total_cap_is_named(self):
        errs = self.errors("invalid/total-over-cap.json")
        self.assertTrue(any("total bytes" in e for e in errs), errs)

    def test_live_shape_is_accepted(self):
        errs = self.errors("valid/live-2026-12-13.json")
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
