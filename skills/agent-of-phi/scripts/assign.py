#!/usr/bin/env python3
"""Assign Spark, Auditor and Weaver seats with a deterministic Phi score.

The request and result shapes are in ``assets/assignment.schema.json``. The
function is pure: it reads the request dict and returns the result dict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PHI = (1.0 + 5.0 ** 0.5) / 2.0
SEATS = ("Spark", "Auditor", "Weaver")
RULES = [
    "one agent per seat",
    "Spark and Auditor differ",
    "Weaver and the round's Auditor differ",
    "a busy agent is not assigned",
    "a missing required capability blocks the seat",
    "score is fit + independence / PHI",
    "ties break by agent name",
]


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _text_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ValueError(f"{field} must be a list of non-empty strings")
    return list(value)


def _parse_request(request: Any) -> tuple[str, list[str], dict[str, list[str]], list[dict[str, Any]], dict[str, tuple[str, str]]]:
    if not isinstance(request, dict):
        raise ValueError("request must be a JSON object")

    task = _text(request.get("task"), "task")

    raw_seats = request.get("seats")
    if not isinstance(raw_seats, list) or not raw_seats:
        raise ValueError("seats must be a non-empty list")
    if any(seat not in SEATS for seat in raw_seats):
        raise ValueError("seats must contain only Spark, Auditor and Weaver")
    if len(set(raw_seats)) != len(raw_seats):
        raise ValueError("seats must not repeat")
    seats = [seat for seat in SEATS if seat in set(raw_seats)]

    raw_required = request.get("required", {})
    if not isinstance(raw_required, dict):
        raise ValueError("required must be an object")
    required: dict[str, list[str]] = {}
    for seat, capabilities in raw_required.items():
        if seat not in SEATS:
            raise ValueError(f"required names an unknown seat: {seat}")
        required[seat] = _text_list(capabilities, f"required.{seat}")

    raw_agents = request.get("agents")
    if not isinstance(raw_agents, list) or not raw_agents:
        raise ValueError("agents must be a non-empty list")
    agents: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_agents):
        if not isinstance(item, dict):
            raise ValueError(f"agents[{index}] must be an object")
        name = _text(item.get("name"), f"agents[{index}].name")
        if name in seen:
            raise ValueError(f"agents has a duplicate name: {name}")
        seen.add(name)
        capabilities = _text_list(item.get("capabilities"), f"agents[{index}].capabilities")
        busy = item.get("busy", False)
        if not isinstance(busy, bool):
            raise ValueError(f"agents[{index}].busy must be true or false")
        agents.append({"name": name, "capabilities": set(capabilities), "busy": busy})

    raw_last = request.get("last_seats", {})
    if not isinstance(raw_last, dict):
        raise ValueError("last_seats must be an object")
    last: dict[str, tuple[str, str]] = {}
    for name, item in raw_last.items():
        if name not in seen:
            raise ValueError(f"last_seats names an unknown agent: {name}")
        if not isinstance(item, dict):
            raise ValueError(f"last_seats.{name} must be an object")
        last_task = _text(item.get("task"), f"last_seats.{name}.task")
        last_seat = _text(item.get("seat"), f"last_seats.{name}.seat")
        if last_seat not in SEATS:
            raise ValueError(f"last_seats.{name}.seat must be Spark, Auditor or Weaver")
        last[name] = (last_task, last_seat)

    return task, seats, required, agents, last


def _reason(
    seat: str,
    required: list[str],
    agents: list[dict[str, Any]],
    used: set[str],
    assigned: dict[str, str],
) -> str:
    want = set(required)
    has_caps = [agent for agent in agents if want <= agent["capabilities"]]
    if not agents:
        return "no agents in the request"
    if not has_caps:
        needed = ", ".join(sorted(want)) if want else "no capabilities"
        return f"no agent has all required capabilities: {needed}"
    free = [agent for agent in has_caps if not agent["busy"]]
    if not free:
        return "every agent with the required capabilities is busy"
    available = [agent for agent in free if agent["name"] not in used]
    if available:
        return "no eligible agent"
    if seat == "Auditor" and assigned.get("Spark") in {agent["name"] for agent in free}:
        return "Spark and Auditor must differ; the capable agent already holds Spark"
    if seat == "Weaver" and assigned.get("Auditor") in {agent["name"] for agent in free}:
        return "Weaver and the round's Auditor must differ; the capable agent already holds Auditor"
    return "every capable agent already holds another seat"


def assign(request: dict[str, Any]) -> dict[str, Any]:
    """Return the seat assignment for ``request``.

    Raises ``ValueError`` for a malformed request. A well-formed request that
    cannot fill a seat returns that seat in ``unassigned`` with a reason.
    """
    task, seats, required, agents, last = _parse_request(request)

    assigned: dict[str, str] = {}
    used: set[str] = set()
    result_seats: list[dict[str, Any]] = []
    unassigned: list[dict[str, str]] = []

    for seat in seats:
        want = set(required.get(seat, []))
        candidates: list[tuple[float, str, float, int]] = []
        for agent in agents:
            name = agent["name"]
            if agent["busy"] or name in used:
                continue
            fit = 1.0 if not want else len(agent["capabilities"] & want) / len(want)
            if fit < 1.0:
                continue
            last_task, last_seat = last.get(name, ("", ""))
            independence = 1 if last_task == task and last_seat != seat else 0
            score = fit + independence / PHI
            candidates.append((score, name, fit, independence))

        if not candidates:
            unassigned.append({"seat": seat, "reason": _reason(seat, required.get(seat, []), agents, used, assigned)})
            continue

        candidates.sort(key=lambda item: (-item[0], item[1]))
        score, name, fit, independence = candidates[0]
        assigned[seat] = name
        used.add(name)
        result_seats.append(
            {
                "seat": seat,
                "agent": name,
                "score": round(score, 6),
                "fit": round(fit, 6),
                "independence": independence,
            }
        )

    return {
        "task": task,
        "seats": result_seats,
        "unassigned": unassigned,
        "rules_checked": list(RULES),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Assign Spark, Auditor and Weaver seats.")
    parser.add_argument("path", nargs="?", help="JSON request file; read stdin when omitted")
    args = parser.parse_args(argv)
    try:
        if args.path:
            request = json.loads(Path(args.path).read_text(encoding="utf-8"))
        else:
            request = json.load(sys.stdin)
        result = assign(request)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if not result["unassigned"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
