"""Golden-ratio context allocator.

Input is a total window, an output reserve and parts in priority order. The
allocator holds the reserve, gives each part its minimum, splits the rest with
weights `1 / PHI**index`, honours each maximum, and gives any leftover to the
highest-priority part with room.

The module is pure. It has no clock, no random value and no file access except
the command line's input file. The same input gives the same JSON.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any

PHI = (1.0 + math.sqrt(5.0)) / 2.0
METHOD = "golden-ratio-v1"
EPSILON = 1e-12


class TuneError(ValueError):
    """A request that cannot be allocated."""


def _int(value: Any, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TuneError(f"{name} must be an integer")
    if value < minimum:
        raise TuneError(f"{name} must be at least {minimum}")
    return value


def allocate(total: int, reserve: int, parts: list[dict[str, Any]]) -> dict[str, Any]:
    """Allocate `total` tokens across `parts`, holding `reserve` for the reply."""
    total = _int(total, "total")
    reserve = _int(reserve, "reserve")
    if reserve > total:
        raise TuneError("reserve must not exceed total")
    if not isinstance(parts, list):
        raise TuneError("parts must be a list")

    clean: list[dict[str, Any]] = []
    for index, part in enumerate(parts):
        if not isinstance(part, dict):
            raise TuneError(f"parts[{index}] must be an object")
        name = part.get("name")
        if not isinstance(name, str) or not name.strip():
            raise TuneError(f"parts[{index}].name must be a non-empty string")
        want = _int(part.get("want", 0), f"parts[{index}].want")
        minimum = _int(part.get("min", 0), f"parts[{index}].min")
        maximum = _int(part.get("max", total), f"parts[{index}].max")
        if maximum < minimum:
            raise TuneError(f"parts[{index}].max must be at least min")
        clean.append({"name": name, "want": want, "min": minimum, "max": maximum})

    pool = total - reserve
    minimum_sum = sum(part["min"] for part in clean)

    if pool < minimum_sum:
        got: list[int] = []
        left = pool
        for part in clean:
            take = min(part["min"], left)
            got.append(take)
            left -= take
        return _result(total, reserve, pool, clean, got, unused=0, over=minimum_sum - pool)

    got = [part["min"] for part in clean]
    remaining = pool - sum(got)
    extra = _split(remaining, [part["max"] - part["min"] for part in clean])
    got = [base + add for base, add in zip(got, extra)]

    leftover = pool - sum(got)
    for index, part in enumerate(clean):
        if leftover <= 0:
            break
        room = part["max"] - got[index]
        take = min(room, leftover)
        got[index] += take
        leftover -= take

    got = _enforce_priority(got, clean)
    unused = pool - sum(got)
    return _result(total, reserve, pool, clean, got, unused=unused, over=0)


def allocate_request(request: dict[str, Any]) -> dict[str, Any]:
    """Allocate a request object with `total`, `reserve` and `parts`."""
    if not isinstance(request, dict):
        raise TuneError("request must be an object")
    return allocate(request.get("total"), request.get("reserve", 0), request.get("parts", []))


def _split(remaining: int, caps: list[int]) -> list[int]:
    """Split `remaining` over `caps` with golden-ratio weights."""
    count = len(caps)
    if count == 0 or remaining <= 0:
        return [0] * count
    if sum(caps) <= remaining:
        return list(caps)

    weights = [1.0 / (PHI**index) for index in range(count)]
    total_weight = sum(weights)
    ideal = [remaining * weight / total_weight for weight in weights]
    got = [min(caps[index], int(math.floor(ideal[index]))) for index in range(count)]
    left = remaining - sum(got)

    # Largest remainder, one token at a time. A context window is small; the
    # loop is bounded by the pool and the number of parts.
    while left > 0:
        best = -1
        best_fraction = -1.0
        for index in range(count):
            if got[index] >= caps[index]:
                continue
            fraction = ideal[index] - math.floor(ideal[index])
            if fraction > best_fraction + EPSILON or (
                abs(fraction - best_fraction) <= EPSILON and (best < 0 or index < best)
            ):
                best = index
                best_fraction = fraction
        if best < 0:
            break
        got[best] += 1
        left -= 1
    return got


def _enforce_priority(got: list[int], parts: list[dict[str, Any]]) -> list[int]:
    """Keep the budget non-increasing while honouring every min and max.

    If a later part is larger than the one before it, tokens move up to the
    earlier part when it has room under its max and under the budget of the part
    before it. If the earlier part is at its max or at that ceiling, the later
    part is cut down to the earlier budget. The cut tokens become unused. The
    only impossible case is a later part's min above the earlier budget; the
    caller reports that with `priority_ok: false`.
    """
    result = list(got)
    for index in range(1, len(result)):
        if result[index] <= result[index - 1]:
            continue
        need = result[index] - result[index - 1]
        ceiling = result[index - 2] if index >= 2 else parts[index - 1]["max"]
        room_before = min(parts[index - 1]["max"], ceiling) - result[index - 1]
        move = min(need, max(0, room_before), result[index] - parts[index]["min"])
        if move > 0:
            result[index - 1] += move
            result[index] -= move
        if result[index] > result[index - 1]:
            target = max(result[index - 1], parts[index]["min"])
            if result[index] > target:
                result[index] = target
    return result


def _result(
    total: int,
    reserve: int,
    pool: int,
    parts: list[dict[str, Any]],
    got: list[int],
    *,
    unused: int,
    over: int,
) -> dict[str, Any]:
    rows = []
    for part, value in zip(parts, got):
        rows.append(
            {
                "name": part["name"],
                "want": part["want"],
                "min": part["min"],
                "max": part["max"],
                "got": value,
                "cut": max(0, part["want"] - value),
            }
        )
    priority_ok = all(got[index] >= got[index + 1] for index in range(len(got) - 1))
    return {
        "total": total,
        "reserve": reserve,
        "pool": pool,
        "parts": rows,
        "unused": unused,
        "over": over,
        "method": METHOD,
        "priority_ok": priority_ok,
    }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in {"-h", "--help"}:
        print("usage: tune.py [request.json]", file=sys.stderr)
        print("Reads JSON from the file or stdin and writes the allocation.", file=sys.stderr)
        return 0
    try:
        if args:
            raw = Path(args[0]).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
        request = json.loads(raw)
        result = allocate_request(request)
    except (OSError, json.JSONDecodeError, TuneError) as error:
        print(f"tune: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
