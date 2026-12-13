"""Runs the criterion-8 checker on the skill's real contract, and on broken copies."""
import json, os, shutil, subprocess, sys, tempfile, unittest

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(SKILL, "scripts", "check_contract.py")
CONTRACT = os.path.join(SKILL, "references", "graph-contract.yaml")
FIXTURES = os.path.join(SKILL, "tests", "fixtures", "payloads")


def run(path, fixtures=None):
    command = [sys.executable, "-I", CHECK, path]
    if fixtures is not None:
        command += ["--fixtures", fixtures]
    return subprocess.run(command, capture_output=True, text=True)


class ContractTest(unittest.TestCase):
    def test_real_contract_passes(self):
        out = run(CONTRACT)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("PASS", out.stdout)
        self.assertIn("5 payload schemas", out.stdout)
        self.assertIn("15 fixtures", out.stdout)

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

    def fixture_copy(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        dest = os.path.join(tmp, "payloads")
        shutil.copytree(FIXTURES, dest)
        return dest

    def edit_fixture(self, directory, name, change):
        path = os.path.join(directory, name)
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        change(data)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    def test_missing_field_fixture_fails(self):
        fixtures = self.fixture_copy()
        self.edit_fixture(
            fixtures, "SkillPinFeed-v1.valid.json", lambda data: data.pop("sha256")
        )
        out = run(CONTRACT, fixtures)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("missing field", out.stdout)

    def test_extra_field_fixture_fails(self):
        fixtures = self.fixture_copy()
        self.edit_fixture(
            fixtures,
            "GraphEvolution-v1.valid.json",
            lambda data: data.update({"reviewer": "horus_security_reviewer"}),
        )
        out = run(CONTRACT, fixtures)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("extra field", out.stdout)

    def test_missing_fixture_fails(self):
        fixtures = self.fixture_copy()
        os.remove(os.path.join(fixtures, "TestResult-v1.extra_field.json"))
        out = run(CONTRACT, fixtures)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("TestResult-v1.extra_field.json", out.stdout)

    def test_unexpected_fixture_fails(self):
        fixtures = self.fixture_copy()
        path = os.path.join(fixtures, "PinnedDigest-v1.other.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{}")
        out = run(CONTRACT, fixtures)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("unexpected file", out.stdout)

    def test_open_payload_schema_fails(self):
        out = self.broken(
            "      additionalProperties: false\n",
            "      additionalProperties: true\n",
        )
        self.assertIn("additionalProperties must be false", out)

    def test_required_field_without_schema_fails(self):
        out = self.broken(
            '        skill_id: { type: string, pattern: "^[a-z0-9][a-z0-9-]{0,63}$" }\n',
            "",
        )
        self.assertIn("has no schema", out)

    def test_unknown_schema_keyword_fails(self):
        out = self.broken(
            "      additionalProperties: false\n",
            "      additionalProperties: false\n      requiredd: [skill_id]\n",
        )
        self.assertIn("unknown schema keyword", out)


if __name__ == "__main__":
    unittest.main()
