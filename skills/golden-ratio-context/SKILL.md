---
name: golden-ratio-context
description: Fit a prompt into a small context window with a golden-ratio decay between priority bands. Use when a local model's window is tight, when history crowds out the current user message, or when a prompt builder needs a deterministic token budget for system, memory, screen, history and user text.
---

# Golden Ratio Context Tuning

## Goal

Give each part of a prompt a token budget that fits a fixed context window. Hold
the output reserve. Protect the parts that cannot be cut. Give the highest
priority the largest share. Return the same numbers for the same input.

## When to use

- An on-device model has a 2K, 4K or 8K window.
- A long chat pushes out the system rule or the current user message.
- A Router must fit system text, memory, screen text and history into one turn.
- Two builds must be compared with the same budget, so the split cannot drift.

Do not use this skill to count tokens exactly. It budgets tokens. Use the
engine's tokenizer when one is available; `chars / 4` is only an estimate.

## Workflow

1. List the parts in priority order. The first part is the one you would keep
   last. If the current user message must survive, put it first or give it a
   `min` that covers it.
2. Set `total` and `reserve`. `total` is the engine's input plus output window.
   `reserve` is the space kept for the reply.
3. Set `want`, `min` and `max` for each part, in tokens. `min` is a floor that
   is never cut. `max` is a hard cap. `want` is the amount you would like; the
   output reports the shortfall in `cut`.
4. Call `allocate(total, reserve, parts)` or run
   `python3 scripts/tune.py request.json`.
5. Apply the budget. Cut whole messages or whole blocks, never half a sentence.
   Keep the system rule and the current user message. Drop the lowest priority
   first.
6. Log `over`, `unused` and `priority_ok`. A positive `over` means the minimums
   do not fit. A positive `unused` means every cap is full or the priority cut
   removed tokens. `priority_ok` false means a later part's `min` stopped the
   cut.

## Rules

- The reserve is taken out first and is never cut.
- `min` and `max` are hard. A part never goes below `min` or above `max`.
- The pool is split with weights `1 / PHI**index`, where `PHI` is `1.618...`
  and `index` starts at 0. The first part has the largest weight.
- Integer arithmetic and the largest-remainder method keep the sum exact. No
  token is lost to rounding.
- Leftover after the weighted split goes to the highest-priority part that still
  has room under its `max`.
- A later part never receives more than the part before it. The allocator
  raises the earlier part while it has room, then cuts the later part down to
  the earlier budget. A low `max` on the first part therefore caps every later
  part, and the freed space becomes `unused`. Raise the first part's `max` if
  you need the window. A later part's `min` can stop the cut; `priority_ok` is
  false then.
- The same input gives byte-identical JSON. No clock, no random value, no
  machine path.
- The golden ratio is a fixed decay, not a proof of optimality. It keeps
  adjacent priority bands in a 1.618 relationship. Measure the result on the
  phone before you trust a new ratio.

## Output

```json
{
  "total": 1000,
  "reserve": 100,
  "pool": 900,
  "parts": [
    {"name": "system", "want": 200, "min": 0, "max": 500, "got": 500, "cut": 0},
    {"name": "history", "want": 500, "min": 0, "max": 500, "got": 400, "cut": 100}
  ],
  "unused": 0,
  "over": 0,
  "method": "golden-ratio-v1",
  "priority_ok": true
}
```

- `pool` is `total - reserve`.
- `got` is the budget for the part.
- `cut` is `max(0, want - got)`.
- `over` is how many tokens the minimums need beyond the pool.
- `priority_ok` is false only when a later part's `min` is above the budget of
  the part before it. A low first `max` is not a conflict; it is a cap.

## Verification

Run the tests from this folder:

```bash
python3 -m unittest discover -s tests -v
```

The suite covers the exact sum, the reserve, the first-part rule, `min` and
`max`, stable output, an over-budget request, unused space and a `max` conflict.
A red suite is a failed delivery.

Check one real request before shipping:

```bash
python3 scripts/tune.py request.json
```

Compare `got` with the engine's own prompt count. If the estimate is far off,
lower the budgets; do not raise the window.

## Files

- `scripts/tune.py` — the allocator and the JSON command line.
- `tests/test_tune.py` — the unit tests.
- `SKILL.md` — this file.
