"""Unit tests for HandoffPacket contract, OC-05 budget, and dspy.Refine integration."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pydantic import ValidationError
from contracts.handoff_packet import (
    OC05_MAX_TOKENS,
    HandoffPacket,
    estimate_oc05_tokens,
    handoff_reward_fn,
    refine_handoff_packet,
)


class _StubRefine:
    last_init_kwargs = None

    def __init__(self, *, module, N, reward_fn, threshold, fail_count):
        _StubRefine.last_init_kwargs = {
            "N": N,
            "threshold": threshold,
            "fail_count": fail_count,
            "reward_fn": reward_fn,
        }
        self.module = module
        self.reward_fn = reward_fn
        self.threshold = threshold
        self.fail_count = fail_count

    def __call__(self, **kwargs):
        pred = self.module(**kwargs)
        score = self.reward_fn(kwargs, pred)
        assert score >= self.threshold, f"Reward {score} < threshold {self.threshold}"
        return pred


class HandoffPacketTests(unittest.TestCase):
    def _valid_kwargs(self):
        return {
            "repo": "Alphav00/horus",
            "pr_number": 27,
            "sha256_12": "0123456789ab",
            "requester_seat": "builder",
            "summary": "Lock Horus Lighthouse bridge and HandoffPacket contract.",
            "byte_count": 4096,
            "VERDICT": "READY_FOR_AUDIT",
        }

    def test_valid_packet_frozen_and_extra_forbidden(self):
        pkt = HandoffPacket(**self._valid_kwargs())
        self.assertEqual(pkt.repo, "Alphav00/horus")
        self.assertLessEqual(estimate_oc05_tokens(pkt.model_dump()), OC05_MAX_TOKENS)
        with self.assertRaises(ValidationError):
            pkt.pr_number = 99  # frozen=True
        with self.assertRaises(ValidationError):
            HandoffPacket(**self._valid_kwargs(), extra_field="nope")  # extra="forbid"

    def test_summary_max_512_and_placeholder_rejected(self):
        bad = self._valid_kwargs()
        bad["summary"] = "x" * 513
        with self.assertRaises(ValidationError):
            HandoffPacket(**bad)

        bad_ph = self._valid_kwargs()
        bad_ph["summary"] = "Merge <INSERT_PR_TITLE>"
        with self.assertRaises(ValidationError):
            HandoffPacket(**bad_ph)

    def test_refine_handoff_packet_parameters_and_post_assertion(self):
        def fake_module(**kwargs):
            return kwargs

        pkt = refine_handoff_packet(fake_module, refine_cls=_StubRefine, **self._valid_kwargs())
        self.assertIsInstance(pkt, HandoffPacket)
        self.assertEqual(_StubRefine.last_init_kwargs["threshold"], 1.0)
        self.assertEqual(_StubRefine.last_init_kwargs["fail_count"], 1)
        self.assertEqual(handoff_reward_fn({}, pkt), 1.0)


if __name__ == "__main__":
    unittest.main()
