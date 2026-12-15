"""Validated HandoffPacket contract for Horus Lighthouse bridge (OC-05 & DSPy Refine)."""
from __future__ import annotations

import json
import math
from typing import Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

try:
    import dspy
except ImportError:  # pragma: no cover - optional runtime dependency
    dspy = None  # type: ignore[assignment]

try:
    from contracts import zp as _zp
except ImportError:  # pragma: no cover
    import zp as _zp  # type: ignore[no-redef]

OC05_MAX_TOKENS = 1500
SUMMARY_MAX_CHARS = 512

VerdictType = Literal[
    "READY_FOR_RESEARCHER",
    "READY_FOR_AUDIT",
    "AUDIT_PASS",
    "REJECTED",
    "HOLD",
]


def estimate_oc05_tokens(payload: dict[str, Any]) -> int:
    """Deterministic upper-bound token estimate (~4 chars/token) for OC-05 enforcement."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return math.ceil(len(serialized) / 4)


class HandoffPacket(BaseModel):
    """Immutable, closed-world handoff packet between Builder, Researcher, and Auditor seats."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    repo: str = Field(..., min_length=3, max_length=128, pattern=r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
    pr_number: int = Field(..., ge=1, le=9999999)
    sha256_12: str = Field(..., pattern=r"^[0-9a-f]{12}$")
    requester_seat: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,32}$")
    summary: str = Field(..., min_length=1, max_length=SUMMARY_MAX_CHARS)
    byte_count: int = Field(..., ge=1)
    VERDICT: VerdictType

    @field_validator("summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("summary must be non-empty")
        if len(stripped) > SUMMARY_MAX_CHARS:
            raise ValueError(f"summary exceeds {SUMMARY_MAX_CHARS} characters")
        zp_res = _zp.evaluate(stripped)
        for rule_id in ("ZP-01", "ZP-05"):
            if not zp_res[rule_id]["passed"]:
                raise ValueError(f"placeholder or BOM violation ({rule_id}) in summary")
        return stripped

    @model_validator(mode="after")
    def _validate_oc05_budget(self) -> "HandoffPacket":
        tokens = estimate_oc05_tokens(self.model_dump())
        if tokens > OC05_MAX_TOKENS:
            raise ValueError(f"OC-05 token ceiling exceeded: {tokens} > {OC05_MAX_TOKENS}")
        return self

    def to_handshake_payload(self) -> dict[str, Any]:
        """Serialize to the POST /v1/approvals handshake request body."""
        return {
            "repo": self.repo,
            "pr_number": self.pr_number,
            "sha256_12": self.sha256_12,
            "requester_seat": self.requester_seat,
            "summary": self.summary,
        }


def handoff_reward_fn(args: Any, pred: Any) -> float:
    """DSPy Refine reward function: 1.0 iff pred validates as OC-05 compliant HandoffPacket."""
    try:
        data = pred.model_dump() if isinstance(pred, BaseModel) else dict(pred)
        packet = HandoffPacket.model_validate(data)
        if estimate_oc05_tokens(packet.model_dump()) > OC05_MAX_TOKENS:
            return 0.0
        return 1.0
    except Exception:
        return 0.0


def refine_handoff_packet(
    module: Callable[..., Any],
    *,
    N: int = 3,
    refine_cls: Any = None,
    **kwargs: Any,
) -> HandoffPacket:
    """Run dspy.Refine(..., threshold=1.0, fail_count=1) and assert post-Refine invariants."""
    cls = refine_cls or (dspy.Refine if dspy is not None else None)
    if cls is None:
        raise ImportError("dspy is required for refine_handoff_packet when refine_cls is not provided")

    refiner = cls(
        module=module,
        N=N,
        reward_fn=handoff_reward_fn,
        threshold=1.0,
        fail_count=1,
    )
    raw_pred = refiner(**kwargs)
    data = raw_pred.model_dump() if isinstance(raw_pred, BaseModel) else dict(raw_pred)
    packet = HandoffPacket.model_validate(data)

    # Post-Refine assertions
    assert isinstance(packet, HandoffPacket)
    assert len(packet.summary) <= SUMMARY_MAX_CHARS
    assert estimate_oc05_tokens(packet.model_dump()) <= OC05_MAX_TOKENS
    assert handoff_reward_fn(kwargs, packet) == 1.0
    return packet
