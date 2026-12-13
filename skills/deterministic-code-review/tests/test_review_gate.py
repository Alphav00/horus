import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from review_gate import review


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ReviewGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.path = "src/a.kt"
        self.file = self.root / self.path
        self.file.parent.mkdir(parents=True)
        self.content = "val x = 1\n"
        self.file.write_text(self.content, encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def request(self, **over):
        request = {
            "author": "Daphne",
            "reviewer": "Gemini",
            "base_green": True,
            "tests": {
                "command": "gradle test",
                "ran": 12,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "ok": True,
            },
            "files": [
                {
                    "path": self.path,
                    "bytes": len(self.content.encode("utf-8")),
                    "sha256": sha(self.content),
                    "declared": True,
                    "root": str(self.root),
                }
            ],
            "gates": [{"name": "unit", "ok": True, "detail": "12 passed"}],
            "diff": (
                "diff --git a/src/a.kt b/src/a.kt\n"
                "--- a/src/a.kt\n"
                "+++ b/src/a.kt\n"
                "@@ -1 +1,2 @@\n"
                " val x = 1\n"
                "+val y = 2\n"
            ),
            "diff_files": [self.path],
            "forbidden_hits": [],
            "allow": [],
        }
        request.update(over)
        return request

    def with_added(self, line: str, **over):
        request = self.request(**over)
        request["diff"] = request["diff"] + f"+{line}\n"
        return request

    def codes(self, result):
        return {finding["code"] for finding in result["findings"]}

    def test_clean_request_passes(self):
        result = review(self.request())
        self.assertEqual("PASS", result["verdict"])
        self.assertEqual([], result["findings"])
        self.assertTrue(all(check["ok"] for check in result["checks"]))

    def test_placeholder_blocks(self):
        result = review(self.with_added("val z = PLACEHOLDER"))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("PLACEHOLDER", self.codes(result))

    def test_unresolved_template_marker_blocks(self):
        marker = "{" * 2
        result = review(self.with_added(f"val z = {marker} topic " + "}" * 2))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("PLACEHOLDER", self.codes(result))

    def test_receipt_mismatch_blocks(self):
        request = self.request()
        request["files"][0]["sha256"] = sha("other")
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("RECEIPT_MISMATCH", self.codes(result))

    def test_skipped_test_blocks(self):
        result = review(self.with_added('@Disabled("slow")'))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("SKIPPED_TEST", self.codes(result))

    def test_undeclared_file_blocks(self):
        request = self.request()
        request["diff_files"] = [self.path, "src/b.kt"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNDECLARED_FILE", self.codes(result))

    def test_author_equals_reviewer_blocks(self):
        request = self.request(reviewer="Daphne")
        request["allow"] = [{"path": "Daphne", "token": "SELF_REVIEW"}]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("SELF_REVIEW", self.codes(result))

    def test_output_is_stable(self):
        request = self.request()
        first = json.dumps(review(request), sort_keys=True)
        second = json.dumps(review(request), sort_keys=True)
        self.assertEqual(first, second)

    def test_allow_entry_clears_a_token(self):
        request = self.with_added("// FIXME later")
        request["allow"] = [{"path": self.path, "token": "FIXME"}]
        result = review(request)
        self.assertEqual("PASS", result["verdict"])
        self.assertNotIn("FORBIDDEN_TOKEN", self.codes(result))

    def test_red_test_changes(self):
        request = self.request()
        request["tests"]["failed"] = 1
        request["tests"]["ok"] = False
        result = review(request)
        self.assertEqual("CHANGES", result["verdict"])
        self.assertIn("TESTS_RED", self.codes(result))

    def test_failed_gate_blocks(self):
        request = self.request()
        request["gates"][0]["ok"] = False
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("GATE_FAILED", self.codes(result))

    def test_base_green_false_blocks(self):
        result = review(self.request(base_green=False))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("BASE_RED", self.codes(result))

    def test_string_false_base_blocks(self):
        result = review(self.request(base_green="false"))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_string_false_tests_ok_blocks(self):
        request = self.request()
        request["tests"]["ok"] = "false"
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_string_false_gate_ok_blocks(self):
        request = self.request()
        request["gates"][0]["ok"] = "false"
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_string_false_declared_blocks(self):
        request = self.request()
        request["files"][0]["declared"] = "false"
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_missing_files_blocks(self):
        request = self.request()
        del request["files"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_missing_gates_blocks(self):
        request = self.request()
        del request["gates"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_missing_tests_blocks(self):
        request = self.request()
        del request["tests"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_empty_diff_blocks(self):
        result = review(self.request(diff=""))
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("NO_SCAN", self.codes(result))

    def test_empty_diff_with_explicit_todo_changes(self):
        request = self.request(diff="", forbidden_hits=[{"path": self.path, "token": "TODO"}])
        result = review(request)
        self.assertEqual("CHANGES", result["verdict"])
        self.assertIn("FORBIDDEN_TOKEN", self.codes(result))

    def test_skipped_count_blocks(self):
        request = self.request()
        request["tests"]["skipped"] = 2
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("SKIPPED_TEST", self.codes(result))

    def test_test_errors_changes(self):
        request = self.request()
        request["tests"]["errors"] = 1
        result = review(request)
        self.assertEqual("CHANGES", result["verdict"])
        self.assertIn("TESTS_RED", self.codes(result))

    def test_zero_tests_changes(self):
        request = self.request()
        request["tests"]["ran"] = 0
        result = review(request)
        self.assertEqual("CHANGES", result["verdict"])
        self.assertIn("TESTS_RED", self.codes(result))

    def test_declared_false_blocks(self):
        request = self.request()
        request["files"][0]["declared"] = False
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNDECLARED_FILE", self.codes(result))

    def test_default_forbidden_token_changes(self):
        result = review(self.with_added("// " + "TO" + "DO" + ": later"))
        self.assertEqual("CHANGES", result["verdict"])
        self.assertIn("FORBIDDEN_TOKEN", self.codes(result))

    def test_unknown_field_blocks(self):
        request = self.request()
        request["debug_bypass"] = True
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_missing_test_field_blocks(self):
        request = self.request()
        del request["tests"]["command"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_unknown_gate_field_blocks(self):
        request = self.request()
        request["gates"][0]["bypass"] = True
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_malformed_hit_blocks(self):
        request = self.request(forbidden_hits=[{"path": self.path, "token": "NOPE"}])
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("INVALID_INPUT", self.codes(result))

    def test_receipt_without_root_blocks(self):
        request = self.request()
        del request["files"][0]["root"]
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNVERIFIED_RECEIPT", self.codes(result))

    def test_undeclared_diff_path_blocks(self):
        request = self.request()
        request["diff_files"] = []
        request["diff"] = request["diff"].replace("src/a.kt", "src/b.kt")
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNDECLARED_FILE", self.codes(result))

    def test_plain_unified_diff_path_blocks(self):
        request = self.request()
        request["diff_files"] = []
        request["diff"] = (
            "--- a/src/a.kt\n"
            "+++ b/src/b.kt\n"
            "@@ -1 +1,2 @@\n"
            " val x = 1\n"
            "+val y = 2\n"
        )
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNDECLARED_FILE", self.codes(result))

    def test_quoted_diff_path_blocks(self):
        request = self.request()
        request["diff_files"] = []
        request["diff"] = (
            'diff --git "a/src/my file.kt" "b/src/my file.kt"\n'
            '--- "a/src/my file.kt"\n'
            '+++ "b/src/my file.kt"\n'
            "@@ -1 +1,2 @@\n"
            " val x = 1\n"
            "+val y = 2\n"
        )
        result = review(request)
        self.assertEqual("BLOCK", result["verdict"])
        self.assertIn("UNDECLARED_FILE", self.codes(result))


if __name__ == "__main__":
    unittest.main()
