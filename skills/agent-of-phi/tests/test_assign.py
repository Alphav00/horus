from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from assign import PHI, assign  # noqa: E402


def request(agents=None, required=None, last_seats=None):
    return {
        "task": "T-1",
        "seats": ["Spark", "Auditor", "Weaver"],
        "required": required
        or {
            "Spark": ["build", "test"],
            "Auditor": ["review", "test"],
            "Weaver": ["build", "test"],
        },
        "agents": agents
        or [
            {"name": "Ada", "capabilities": ["build", "test"]},
            {"name": "Bao", "capabilities": ["build", "test", "review"]},
            {"name": "Cy", "capabilities": ["build", "test"]},
        ],
        "last_seats": last_seats or {},
    }


class AssignTest(unittest.TestCase):
    def test_clean_assignment_uses_three_distinct_agents(self):
        result = assign(request())
        self.assertEqual(["Spark", "Auditor", "Weaver"], [item["seat"] for item in result["seats"]])
        names = [item["agent"] for item in result["seats"]]
        self.assertEqual(3, len(set(names)))
        self.assertEqual([], result["unassigned"])
        self.assertIn("Spark and Auditor differ", result["rules_checked"])

    def test_self_review_is_blocked_when_the_spark_agent_is_the_only_reviewer(self):
        agents = [
            {"name": "Ada", "capabilities": ["build", "test", "review"]},
            {"name": "Bao", "capabilities": ["build", "test"]},
        ]
        result = assign(
            request(
                agents=agents,
                required={
                    "Spark": ["build", "test"],
                    "Auditor": ["review", "test"],
                    "Weaver": ["build", "test"],
                },
            )
        )
        self.assertEqual("Ada", result["seats"][0]["agent"])
        self.assertEqual("Auditor", result["unassigned"][0]["seat"])
        self.assertIn("Spark and Auditor must differ", result["unassigned"][0]["reason"])

    def test_weaver_is_never_the_auditor(self):
        result = assign(request())
        seats = {item["seat"]: item["agent"] for item in result["seats"]}
        self.assertNotEqual(seats["Auditor"], seats["Weaver"])
        self.assertNotEqual(seats["Spark"], seats["Auditor"])

    def test_tie_breaks_by_agent_name(self):
        agents = [
            {"name": "Zoe", "capabilities": ["build", "test", "review"]},
            {"name": "Ada", "capabilities": ["build", "test", "review"]},
        ]
        result = assign(request(agents=agents))
        self.assertEqual("Ada", result["seats"][0]["agent"])
        self.assertEqual("Spark", result["seats"][0]["seat"])
        self.assertEqual("Zoe", result["seats"][1]["agent"])

    def test_missing_capability_leaves_the_auditor_unassigned(self):
        agents = [
            {"name": "Ada", "capabilities": ["build", "test"]},
            {"name": "Bao", "capabilities": ["build", "test"]},
        ]
        result = assign(request(agents=agents))
        self.assertEqual(["Auditor"], [item["seat"] for item in result["unassigned"]])
        self.assertIn("required capabilities", result["unassigned"][0]["reason"])

    def test_busy_agent_is_skipped(self):
        agents = [
            {"name": "Ada", "capabilities": ["build", "test", "review"], "busy": True},
            {"name": "Bao", "capabilities": ["build", "test"]},
        ]
        result = assign(request(agents=agents))
        self.assertEqual("Bao", result["seats"][0]["agent"])
        self.assertEqual("Auditor", result["unassigned"][0]["seat"])
        self.assertIn("busy", result["unassigned"][0]["reason"])

    def test_independence_raises_the_score(self):
        agents = [
            {"name": "Ada", "capabilities": ["build", "test"]},
            {"name": "Bao", "capabilities": ["build", "test"]},
        ]
        result = assign(
            request(
                agents=agents,
                last_seats={"Bao": {"task": "T-1", "seat": "Auditor"}},
            )
        )
        spark = result["seats"][0]
        self.assertEqual("Bao", spark["agent"])
        self.assertEqual(1, spark["independence"])
        self.assertAlmostEqual(1.0 + 1.0 / PHI, spark["score"], places=6)

    def test_same_request_gives_the_same_result(self):
        first = assign(request())
        second = assign(request())
        self.assertEqual(first, second)

    def test_unknown_seat_is_rejected(self):
        bad = request()
        bad["seats"] = ["Spark", "Owner"]
        with self.assertRaises(ValueError):
            assign(bad)

    def test_missing_task_is_rejected(self):
        bad = request()
        bad.pop("task")
        with self.assertRaises(ValueError):
            assign(bad)


if __name__ == "__main__":
    unittest.main()
