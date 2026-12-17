import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import triage  # noqa: E402

CAT = triage.load_catalog()

CASES = [
    ("HTTP 503 Service Unavailable", "TRANSIENT", "RETRY"),
    ("ECONNRESET while reading", "TRANSIENT", "RETRY"),
    ("HTTP 429 Too Many Requests; Retry-After: 30", "RATE_LIMIT", "RETRY"),
    ("HTTP 401 Unauthorized", "AUTH", "STOP"),
    ("403 Resource not accessible by integration", "PERMISSION", "STOP"),
    ("connect_rejected, HTTP 403 (this session's network settings don't allow this host)", "POLICY", "STOP"),
    ("! [rejected] main -> main (fetch first)", "CONFLICT", "RETRY"),
    ("FileNotFoundError: [Errno 2] No such file or directory: 'x.json'", "NOT_FOUND", "RETRY"),
    ("jsonschema.exceptions.ValidationError: 'title' is a required property", "INPUT", "RETRY"),
    ("payload_sha256 does not match the JCS payload", "INTEGRITY", "STOP"),
    ("verify.py: action HEAVE_TO chart not checked", "BEACON", "STOP"),
    ("REJECT_UNVERIFIED: signature does not verify", "INTEGRITY", "STOP"),
    ("OSError: [Errno 28] No space left on device", "RESOURCE", "RETRY"),
    ("the frobnicator sneezed", "UNKNOWN", "STOP"),
]


class Triage(unittest.TestCase):
    def test_catalog_cases(self):
        for text, cls, decision in CASES:
            with self.subTest(text=text):
                r = triage.classify(text, CAT)
                self.assertEqual((r["class"], r["decision"]), (cls, decision))

    def test_third_identical_retry_escalates(self):
        r = triage.classify("HTTP 503 at 2026-12-17T00:00:01Z", CAT, attempt=3)
        self.assertEqual(r["decision"], "ESCALATE")

    def test_fix_once_then_escalate(self):
        r = triage.classify("HTTP 404 Not Found", CAT, attempt=2)
        self.assertEqual(r["decision"], "ESCALATE")

    def test_fingerprint_ignores_volatile_parts(self):
        a = triage.fingerprint("timeout after 30s req 9f8e7d6c5b at 2026-12-17T00:00:01Z")
        b = triage.fingerprint("timeout after 45s req 0a1b2c3d4e at 2026-12-18T11:22:33Z")
        self.assertEqual(a, b)
        self.assertNotEqual(a, triage.fingerprint("HTTP 401 Unauthorized"))

    def test_redaction(self):
        text = ("401 Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123 for someone@example.com "
                "at https://api.example.com/x?token=s3cret ghp_ABCDEFGHIJKLMNOPQRSTUVWX")
        out = triage.classify(text, CAT)["excerpt"]
        for leak in ("abcdefghijklmnop", "someone@example.com", "s3cret", "ghp_ABCDEF"):
            self.assertNotIn(leak, out)

    def test_history_counts_identical_failures(self):
        with tempfile.TemporaryDirectory() as d:
            hist = Path(d) / "h.jsonl"
            codes = []
            for n in range(3):
                with redirect_stdout(io.StringIO()) as out:
                    codes.append(triage.main([f"ETIMEDOUT after {n + 10}s", "--history", str(hist)]))
            self.assertEqual(codes, [0, 0, 1])
            self.assertEqual(json.loads(out.getvalue())["decision"], "ESCALATE")

    def test_usage_errors(self):
        self.assertEqual(triage.main(["   "]), 2)
        self.assertEqual(triage.main(["x", "--attempt", "0"]), 2)

    def test_every_class_has_a_rule_or_is_unknown(self):
        used = {r["class"] for r in CAT["rules"]} | {"UNKNOWN"}
        self.assertEqual(used, set(CAT["classes"]))


if __name__ == "__main__":
    unittest.main()
