"""Runs the criterion-8 checker on the skill's real contract, and on broken copies."""
import os, shutil, subprocess, sys, tempfile, unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(SKILL, "scripts", "check_contract.py")
CONTRACT = os.path.join(SKILL, "references", "graph-contract.yaml")


def run(path):
    return subprocess.run([sys.executable, "-I", CHECK, path], capture_output=True, text=True)


class ContractTest(unittest.TestCase):
    def test_real_contract_passes(self):
        out = run(CONTRACT)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("PASS", out.stdout)

    def broken(self, old, new):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.mkdir(os.path.join(tmp, "references"))
        text = open(CONTRACT, encoding="utf-8").read()
        self.assertIn(old, text)
        path = os.path.join(tmp, "references", "graph-contract.yaml")
        open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
        out = run(path)
        self.assertEqual(out.returncode, 1, out.stdout)
        return out.stdout

    def test_unset_fails(self):
        self.assertIn("unset", self.broken("  max_depth: 1", "  max_depth: unset"))

    def test_missing_activation_fails(self):
        self.assertIn(
            "activation",
            self.broken('    activation: "a release is published"\n', ""),
        )

    def test_string_version_fails(self):
        self.assertIn(
            "integer",
            self.broken(
                "bounds_version: { type: integer, minimum: 1 }",
                "bounds_version: { type: string, minimum: 1 }",
            ),
        )

    def test_excluded_schema_in_governance_fails(self):
        self.assertIn(
            "excluded",
            self.broken(
                "frozen_rules:\n",
                "frozen_rules:\n  golden_ratio:\n    value: 1\n    visible_to: [skill_install]\n    mutable_by: [horus_release_owner]\n",
            ),
        )

    def test_duplicate_key_fails(self):
        self.assertIn(
            "duplicate",
            self.broken("  max_depth: 1\n", "  max_depth: 1\n  max_depth: 2\n"),
        )

    def test_grounding_path_typo_fails(self):
        self.assertIn(
            "required_grounding_path",
            self.broken(
                "required_grounding_path: [publisher_sha256_pin,",
                "required_grounding_path: [publisher_sha_pin,",
            ),
        )

    def test_unknown_edge_endpoint_fails(self):
        self.assertIn(
            "not a loop or anchor",
            self.broken("    from: core_test_suite", "    from: nowhere"),
        )


if __name__ == "__main__":
    unittest.main()
