"""Tests for the golden-ratio context allocator."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import tune


def make(total: int = 1000, reserve: int = 0) -> list[dict[str, object]]:
    return [
        {"name": "system", "want": 100, "min": 0, "max": 1000},
        {"name": "memory", "want": 100, "min": 0, "max": 1000},
        {"name": "history", "want": 100, "min": 0, "max": 1000},
    ]


class GoldenRatioContextTest(unittest.TestCase):
    def test_sum_equals_pool(self) -> None:
        result = tune.allocate(1000, 200, make())
        self.assertEqual(result["pool"], 800)
        self.assertEqual(sum(part["got"] for part in result["parts"]) + result["unused"], result["pool"])
        self.assertEqual(result["over"], 0)

    def test_reserve_is_held(self) -> None:
        result = tune.allocate(4096, 512, make())
        self.assertEqual(result["total"], 4096)
        self.assertEqual(result["reserve"], 512)
        self.assertEqual(result["pool"], 3584)
        self.assertLessEqual(sum(part["got"] for part in result["parts"]), 3584)

    def test_top_part_wins(self) -> None:
        result = tune.allocate(1000, 0, make())
        got = [part["got"] for part in result["parts"]]
        self.assertGreaterEqual(got[0], got[1])
        self.assertGreaterEqual(got[1], got[2])
        self.assertTrue(result["priority_ok"])

    def test_min_and_max_are_honoured(self) -> None:
        parts = [
            {"name": "system", "want": 500, "min": 100, "max": 120},
            {"name": "history", "want": 500, "min": 50, "max": 60},
        ]
        result = tune.allocate(1000, 0, parts)
        first, second = result["parts"]
        self.assertGreaterEqual(first["got"], 100)
        self.assertLessEqual(first["got"], 120)
        self.assertGreaterEqual(second["got"], 50)
        self.assertLessEqual(second["got"], 60)
        self.assertEqual(result["unused"], 820)
        self.assertTrue(result["priority_ok"])

    def test_same_input_gives_same_bytes(self) -> None:
        first = json.dumps(tune.allocate(1000, 200, make()), sort_keys=True)
        second = json.dumps(tune.allocate(1000, 200, make()), sort_keys=True)
        self.assertEqual(first, second)

    def test_over_budget_is_reported(self) -> None:
        parts = [
            {"name": "system", "want": 60, "min": 60, "max": 100},
            {"name": "user", "want": 60, "min": 60, "max": 100},
        ]
        result = tune.allocate(100, 10, parts)
        self.assertEqual(result["pool"], 90)
        self.assertEqual(result["over"], 30)
        self.assertEqual(result["unused"], 0)
        self.assertEqual([part["got"] for part in result["parts"]], [60, 30])
        self.assertEqual(sum(part["got"] for part in result["parts"]), 90)

    def test_unused_space_when_caps_are_full(self) -> None:
        parts = [{"name": "system", "want": 500, "min": 0, "max": 100}]
        result = tune.allocate(1000, 0, parts)
        self.assertEqual(result["parts"][0]["got"], 100)
        self.assertEqual(result["unused"], 900)
        self.assertEqual(result["over"], 0)

    def test_first_max_caps_later_parts(self) -> None:
        parts = [
            {"name": "system", "want": 100, "min": 0, "max": 50},
            {"name": "history", "want": 100, "min": 0, "max": 1000},
        ]
        result = tune.allocate(1000, 0, parts)
        self.assertEqual([part["got"] for part in result["parts"]], [50, 50])
        self.assertEqual(result["unused"], 900)
        self.assertTrue(result["priority_ok"])
        self.assertEqual(sum(part["got"] for part in result["parts"]) + result["unused"], result["pool"])

    def test_min_conflict_is_reported(self) -> None:
        parts = [
            {"name": "system", "want": 50, "min": 0, "max": 50},
            {"name": "user", "want": 100, "min": 60, "max": 100},
        ]
        result = tune.allocate(1000, 0, parts)
        self.assertEqual([part["got"] for part in result["parts"]], [50, 60])
        self.assertFalse(result["priority_ok"])

    def test_bad_input_names_the_field(self) -> None:
        with self.assertRaises(tune.TuneError) as caught:
            tune.allocate(100, 0, [{"name": "system", "want": 10, "min": 20, "max": 10}])
        self.assertIn("max must be at least min", str(caught.exception))

    def test_empty_parts_returns_the_pool(self) -> None:
        result = tune.allocate(100, 20, [])
        self.assertEqual(result["pool"], 80)
        self.assertEqual(result["unused"], 80)
        self.assertEqual(result["parts"], [])


if __name__ == "__main__":
    unittest.main()
