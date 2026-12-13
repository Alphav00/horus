import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from signals import analyze  # noqa: E402

HASH_A = "a" * 64
HASH_B = "b" * 64


def node(ident, kind, **extra):
    data = {
        "id": ident,
        "type": kind,
        "state": "open",
        "owner": "chi",
        "evidence": ["run:41"],
    }
    data.update(extra)
    return data


def edge(ident, kind, source, target, **extra):
    data = {
        "id": ident,
        "type": kind,
        "from": source,
        "to": target,
        "state": "ok",
        "owner": "chi",
        "evidence": ["run:41"],
    }
    data.update(extra)
    return data


def clean_graph():
    return {
        "nodes": [
            node("agent:a1", "agent", state="ready"),
            node("agent:a2", "agent", state="ready"),
            node("seat:s1", "seat", state="held"),
            node("task:t1", "task"),
            node(
                "artifact:r1",
                "artifact",
                state="sealed",
                sha256=HASH_A,
                expected_sha256=HASH_A,
            ),
            node("gate:g1", "gate", state="ok"),
        ],
        "edges": [
            edge("e1", "holds", "agent:a1", "seat:s1"),
            edge("e2", "authors", "agent:a1", "task:t1"),
            edge("e3", "reviews", "agent:a2", "task:t1"),
            edge("e4", "produces", "agent:a1", "artifact:r1"),
            edge("e5", "checks", "gate:g1", "task:t1"),
        ],
    }


def codes(report):
    return {(signal["node"], signal["code"]) for signal in report["signals"]}


class SignalsTest(unittest.TestCase):
    def test_clean_graph_has_no_signals(self):
        report = analyze(clean_graph())
        self.assertEqual([], report["signals"])
        self.assertEqual(0, report["summary"]["total"])
        self.assertEqual(6, report["summary"]["nodes"])
        self.assertEqual(5, report["summary"]["edges"])

    def test_self_review_is_at_risk(self):
        graph = clean_graph()
        graph["edges"][2] = edge("e3", "reviews", "agent:a1", "task:t1")
        report = analyze(graph)
        self.assertIn(("task:t1", "AT_RISK"), codes(report))
        risk = next(signal for signal in report["signals"] if signal["code"] == "AT_RISK")
        self.assertEqual("reviewer is the author", risk["detail"])
        self.assertIn("agent:a1", risk["evidence"])

    def test_weaver_must_differ_from_auditor(self):
        graph = clean_graph()
        graph["edges"].append(edge("e6", "repairs", "agent:a2", "task:t1"))
        report = analyze(graph)
        self.assertIn(("task:t1", "AT_RISK"), codes(report))
        risk = next(signal for signal in report["signals"] if signal["code"] == "AT_RISK")
        self.assertEqual("weaver is the auditor", risk["detail"])

    def test_dependency_cycle_is_reported_on_every_member(self):
        graph = {
            "nodes": [
                node("agent:a1", "agent", state="ready"),
                node("agent:a2", "agent", state="ready"),
                node("task:t1", "task"),
                node("task:t2", "task"),
            ],
            "edges": [
                edge("e1", "authors", "agent:a1", "task:t1"),
                edge("e2", "reviews", "agent:a2", "task:t1"),
                edge("e3", "authors", "agent:a1", "task:t2"),
                edge("e4", "reviews", "agent:a2", "task:t2"),
                edge("e5", "feeds", "task:t1", "task:t2", payload="item", acceptance="ok", failure="stop"),
                edge("e6", "feeds", "task:t2", "task:t1", payload="item", acceptance="ok", failure="stop"),
            ],
        }
        report = analyze(graph)
        self.assertIn(("task:t1", "CYCLE"), codes(report))
        self.assertIn(("task:t2", "CYCLE"), codes(report))
        self.assertEqual(2, report["summary"]["by_code"]["CYCLE"])

    def test_node_without_an_edge_is_orphan(self):
        graph = {
            "nodes": [
                node("agent:a1", "agent", state="ready"),
                node("seat:s1", "seat", state="free"),
                node("task:t1", "task"),
            ],
            "edges": [edge("e1", "authors", "agent:a1", "task:t1")],
        }
        report = analyze(graph)
        self.assertIn(("seat:s1", "ORPHAN"), codes(report))
        self.assertIn(("task:t1", "BLOCKED"), codes(report))

    def test_stale_artifact_is_reported(self):
        graph = clean_graph()
        graph["nodes"][4] = node(
            "artifact:r1",
            "artifact",
            state="sealed",
            sha256=HASH_A,
            expected_sha256=HASH_B,
        )
        report = analyze(graph)
        self.assertIn(("artifact:r1", "STALE"), codes(report))

    def test_artifact_without_a_hash_is_stale(self):
        graph = clean_graph()
        graph["nodes"][4] = node("artifact:r1", "artifact", state="sealed")
        report = analyze(graph)
        self.assertIn(("artifact:r1", "STALE"), codes(report))

    def test_failed_gate_blocks_the_gate_and_the_checked_task(self):
        graph = clean_graph()
        graph["nodes"][5] = node("gate:g1", "gate", state="failed")
        report = analyze(graph)
        self.assertIn(("gate:g1", "BLOCKED"), codes(report))
        self.assertIn(("task:t1", "BLOCKED"), codes(report))

    def test_optional_gate_does_not_block_when_it_fails(self):
        graph = clean_graph()
        graph["nodes"][5] = node("gate:g1", "gate", state="failed", required=False)
        report = analyze(graph)
        self.assertNotIn(("gate:g1", "BLOCKED"), codes(report))
        self.assertNotIn(("task:t1", "BLOCKED"), codes(report))

    def test_task_without_a_reviewer_is_blocked(self):
        graph = {
            "nodes": [
                node("agent:a1", "agent", state="ready"),
                node("task:t1", "task"),
            ],
            "edges": [edge("e1", "authors", "agent:a1", "task:t1")],
        }
        report = analyze(graph)
        self.assertIn(("task:t1", "BLOCKED"), codes(report))

    def test_output_is_sorted_and_stable(self):
        graph = clean_graph()
        graph["edges"][2] = edge("e3", "reviews", "agent:a1", "task:t1")
        first = analyze(graph)
        second = analyze(graph)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        keys = [(signal["node"], signal["code"]) for signal in first["signals"]]
        self.assertEqual(sorted(keys), keys)

    def test_edge_to_a_missing_node_is_rejected(self):
        graph = clean_graph()
        graph["edges"].append(edge("e6", "feeds", "task:t1", "task:missing"))
        with self.assertRaises(ValueError):
            analyze(graph)

    def test_feeds_edge_requires_a_contract(self):
        graph = clean_graph()
        graph["edges"].append(edge("e6", "feeds", "task:t1", "artifact:r1"))
        with self.assertRaises(ValueError):
            analyze(graph)


if __name__ == "__main__":
    unittest.main()
