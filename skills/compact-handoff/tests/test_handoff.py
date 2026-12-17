import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import handoff  # noqa: E402


class Handoff(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def receipt(self, rid, sev, status, ts, body=None, summary=None):
        f = self.root / f"{rid}.log"
        f.write_bytes((body or f"raw {rid}").encode())
        return {"id": rid, "ref": f.name, "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
                "severity": sev, "status": status, "ts": ts, "summary": summary or f"summary of {rid}"}

    def write(self, rows):
        p = self.root / "receipts.jsonl"
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return p

    def rows(self):
        return [self.receipt("a", "low", "done", "2026-12-17T01:00:00Z"),
                self.receipt("b", "blocker", "open", "2026-12-16T01:00:00Z"),
                self.receipt("c", "high", "fail", "2026-12-17T02:00:00Z"),
                self.receipt("d", "high", "open", "2026-12-17T03:00:00Z"),
                self.receipt("e", "info", "pass", "2026-12-17T04:00:00Z")]

    def test_ranking_and_pointers(self):
        out = handoff.build(self.write(self.rows()), 3, self.root, "T")
        md = out["markdown"]
        order = [md.index(f"summary of {x}") for x in ("b", "d", "c")]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("summary of a", md)
        self.assertIn("2 more in the receipts file", md)
        self.assertIn("receipts.jsonl", md)
        self.assertEqual((out["band"], out["refs_checked"]), ("GREEN", 5))

    def test_tampered_receipt_refused(self):
        p = self.write(self.rows())
        (self.root / "c.log").write_text("edited after the fact")
        with self.assertRaisesRegex(handoff.Refused, "INTEGRITY"):
            handoff.build(p, 3, self.root, "T")

    def test_missing_ref_refused(self):
        p = self.write(self.rows())
        (self.root / "b.log").unlink()
        with self.assertRaisesRegex(handoff.Refused, "missing"):
            handoff.build(p, 3, self.root, "T")

    def test_ref_escape_refused(self):
        rows = self.rows()
        rows[0]["ref"] = "../etc/passwd"
        with self.assertRaisesRegex(handoff.Refused, "leaves"):
            handoff.build(self.write(rows), 3, self.root, "T")

    def test_urls_are_not_hashed(self):
        rows = self.rows()
        rows[0]["ref"] = "https://github.com/Alphav00/horus/pull/1"
        out = handoff.build(self.write(rows), 3, self.root, "T")
        self.assertEqual(out["refs_checked"], 4)

    def test_budget_shrinks_k_then_refuses(self):
        long = "x" * 200
        rows = [self.receipt(f"r{i}", "high", "open", f"2026-12-17T00:00:{i:02d}Z", summary=long) for i in range(40)]
        out = handoff.build(self.write(rows), 40, None, "T")
        self.assertLess(out["k"], 40)
        self.assertNotEqual(out["band"], "RED")
        self.assertLessEqual(out["tokens"], 1500)

    def test_bad_rows_refused(self):
        for bad in ({"severity": "urgent"}, {"status": "maybe"}, {"sha256": "nothex"}, {"summary": " "}):
            rows = self.rows()
            rows[1].update(bad)
            if "sha256" in bad:
                rows[1].pop("sha256_12", None)
            with self.subTest(bad=bad), self.assertRaises(handoff.Refused):
                handoff.build(self.write(rows), 3, None, "T")

    def test_duplicate_id_refused(self):
        rows = self.rows()
        rows[1]["id"] = "a"
        with self.assertRaisesRegex(handoff.Refused, "duplicate"):
            handoff.build(self.write(rows), 3, None, "T")

    def test_bands(self):
        self.assertEqual([handoff.band(n) for n in (1049, 1050, 1349, 1350, 1500, 1501)],
                         ["GREEN", "YELLOW_EARLY", "YELLOW_EARLY", "YELLOW_CRITICAL", "YELLOW_CRITICAL", "RED"])

    def test_cli(self):
        p = self.write(self.rows())
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            self.assertEqual(handoff.main([str(p), "--json", "--root", str(self.root)]), 0)
        self.assertEqual(json.loads(out.getvalue())["status"], "OK")
        (self.root / "a.log").write_text("changed")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(handoff.main([str(p), "--root", str(self.root)]), 1)
        self.assertIn("REFUSED", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(handoff.main([str(p), "--k", "0"]), 2)


if __name__ == "__main__":
    unittest.main()
