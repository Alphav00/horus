---
name: agent-of-phi
description: Assigns Spark, Auditor and Weaver seats in a multi-agent build so that no agent reviews its own work. Use when a task needs an author, an independent reviewer and a repair seat, or when a roster must be checked for self-review before work starts.
---

# Agent of Phi assignment

## Goal

Turn a task, a roster and each agent's last seat into a deterministic seat
assignment. Spark authors, Auditor reviews, Weaver repairs. The assignment is
valid only when no agent reviews its own work.

## When to use

- A multi-agent build needs the three seats filled before work starts.
- A roster must be checked for a self-review path.
- A seat is empty and you need the exact reason.
- Two agents look equally suitable and the choice must not depend on luck.

Do not use this skill to judge the quality of an agent's work. It assigns seats;
it does not review code.

## Workflow

1. Write the request as JSON. Name the task, the seats, the required
   capabilities of each seat, the agents and their last seat on the task.
2. Run `python3 scripts/assign.py request.json`.
3. Read `seats` and `unassigned`. An unassigned seat is a stop. Fix the roster
   or the capability set, then run again.
4. Record `rules_checked` with the result. The human owner keeps the final call
   on who joins the task.
5. Give the result to the Auditor and Weaver named in it. Do not let the Spark
   agent review its own work.

## Rules

- Assign in the order Spark, Auditor, Weaver.
- Give one agent one seat. No agent holds two seats in the same round.
- Spark and Auditor must differ. Weaver and the round's Auditor must differ.
- Skip a busy agent.
- Skip an agent that lacks any capability the seat requires.
- Score each candidate with `fit + independence / PHI`.
  - `fit` is the share of the seat's required capabilities the agent has.
    A candidate with a missing capability is not eligible.
  - `independence` is 1 when the agent held a different seat on the same task,
    else 0.
  - `PHI` is the golden ratio, `(1 + sqrt(5)) / 2`, about 1.618. The extra
    weight favours an agent that has not just played another seat on this task.
    It is a tie-breaker, not a claim that 1.618 is optimal.
- Sort by score descending, then by agent name ascending. The same request
  always gives the same result.
- Leave a seat unassigned rather than break a rule. Say why.
- The human owns the task and the final roster. The script only applies the
  written rules.

Seat model source: `https://horus.pathofphi.com/blok/AGENTS.md` and the rules
above.

## Output

```json
{
  "task": "T-1",
  "seats": [
    {"agent": "Daphne", "fit": 1.0, "independence": 0, "score": 1.0, "seat": "Spark"},
    {"agent": "MiniMax", "fit": 1.0, "independence": 1, "score": 1.618034, "seat": "Auditor"},
    {"agent": "Claude", "fit": 1.0, "independence": 0, "score": 1.0, "seat": "Weaver"}
  ],
  "unassigned": [],
  "rules_checked": [
    "one agent per seat",
    "Spark and Auditor differ",
    "Weaver and the round's Auditor differ",
    "a busy agent is not assigned",
    "a missing required capability blocks the seat",
    "score is fit + independence / PHI",
    "ties break by agent name"
  ]
}
```

An unassigned seat is a list item such as
`{"seat": "Auditor", "reason": "every capable agent already holds another seat"}`.
The command exits `1` when a seat is unassigned, so a pipeline stops.

## Verification

From this skill folder:

```sh
python3 -m unittest discover -s tests -v
```

The suite has ten tests. It covers a clean assignment, a blocked self-review,
the Weaver and Auditor rule, a tie broken by name, a missing capability, a busy
agent, the independence score, stable output and two bad requests. A red suite
is a failed assignment.

## Files

- `scripts/assign.py` — the pure `assign(request)` function and the command
  line wrapper.
- `assets/assignment.schema.json` — the request and result shape.
- `tests/test_assign.py` — the unit tests.
