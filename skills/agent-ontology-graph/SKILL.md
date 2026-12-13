---
name: agent-ontology-graph
description: Build a typed graph of agents, seats, tasks, artifacts and gates, then derive deterministic BLOCKED, AT_RISK, STALE, ORPHAN and CYCLE signals. Use before or during a multi-agent round, when a task stalls, or when a review needs to see the whole hive at once.
---

# Agent Ontology Graph Signals

## Goal

Turn one hive run into a typed graph. Read the graph to find work that is
blocked, risky, stale, orphaned or cyclic before it reaches main.

## When to use

- Before a multi-agent round, to check that every task has an author and a
  different reviewer.
- When a task stalls and the reason is not clear from the chat.
- When an artifact or a gate result is in doubt.
- When two agents may be reviewing or repairing the same work.
- When a review needs one view of the whole hive.

Do not use a drawing as a contract. Use the graph and its evidence.

## Workflow

1. Collect the run. Write one node for each agent, seat, task, artifact and gate.
2. Give every node an `id`, `type`, `state`, `owner` and `evidence`.
3. Add typed edges. Every edge has `id`, `type`, `from`, `to`, `state`, `owner`
   and `evidence`. A `feeds` edge is a governed edge: also write `payload`,
   `acceptance` and `failure`.
4. Write the graph to `graph.json` and run:

   ```sh
   python3 scripts/signals.py graph.json
   ```

5. Act on the signals:
   - `BLOCKED`: stop the round. Fix the failed gate or assign a reviewer.
   - `AT_RISK`: replace the reviewer or the weaver. No self-review.
   - `STALE`: re-hash the artifact and compare it with the expected value.
   - `ORPHAN`: link the node to the run or remove it.
   - `CYCLE`: break the dependency. A loop cannot land.
6. Keep the graph and the signal report with the run. Name the graph after the
   task, for example `T-14.graph.json`.

## Rules

- One term, one meaning. If a term has two meanings, split the node type.
- The edge rules follow the `governed-agent-graphs` guidance: typed edges,
  reference owners, external anchors, frozen rules and a human root objective.
- A `feeds` edge is a contract: payload, acceptance rule and failure
  behaviour. It must have `payload`, `acceptance` and `failure`. Two loops
  that exchange free text with no schema have a decoration, not an edge.
- Every reference has an owner and an external anchor. A judging loop does not
  reuse the optimizer's evidence.
- Evidence is a hash or a command result, never a claim. An artifact with no
  `sha256` and no `expected_sha256` is `STALE`.
- No self-review. The graph must show `authors` and `reviews` from different
  agents. The auditor must differ from the weaver.
- The human root objective is a node owned by a named human. Agents do not edit
  its meaning.
- Frozen rules and external anchors live outside the agents' write scope.
- A clean graph has no `AT_RISK`, `CYCLE`, `ORPHAN` or `STALE`. A `BLOCKED`
  signal stops the round until the gate passes or the task gets a reviewer.
- Add a node or an edge for a failure you can name, not for symmetry.
- Keep three artifacts apart: the design graph, the run graph and the change
  record. A run graph that cannot be reproduced is not evidence.

## Output

`signals.py` prints JSON with a deterministic order:

```json
{
  "signals": [
    {
      "node": "task:t1",
      "code": "AT_RISK",
      "detail": "reviewer is the author",
      "evidence": ["agent:a1"]
    }
  ],
  "summary": {
    "total": 1,
    "by_code": {"AT_RISK": 1},
    "nodes": 6,
    "edges": 5
  }
}
```

The exit code is `0` when the graph is clean, `1` when it has a signal or is
invalid, and `2` for a usage error.

| Code | What it means | What to do |
|---|---|---|
| `BLOCKED` | A required gate failed, or a task has no reviewer. | Stop the round. Fix the gate or assign a reviewer. |
| `AT_RISK` | The reviewer is the author, or the weaver is the auditor. | Replace one agent. No self-review. |
| `STALE` | An artifact hash does not match its expected hash. | Re-hash the artifact and compare. |
| `ORPHAN` | A node has no edge. | Link it to the run or remove it. |
| `CYCLE` | A `feeds` or `blocks` edge closes a loop. | Break the dependency. |

A clean graph:

```json
{
  "nodes": [
    {"id": "agent:a1", "type": "agent", "state": "ready", "owner": "chi", "evidence": ["run:41"]},
    {"id": "agent:a2", "type": "agent", "state": "ready", "owner": "chi", "evidence": ["run:41"]},
    {"id": "seat:s1", "type": "seat", "state": "held", "owner": "chi", "evidence": ["run:41"]},
    {"id": "task:t1", "type": "task", "state": "open", "owner": "chi", "evidence": ["run:41"]},
    {"id": "artifact:r1", "type": "artifact", "state": "sealed", "owner": "chi", "evidence": ["run:41"], "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    {"id": "gate:g1", "type": "gate", "state": "ok", "owner": "chi", "evidence": ["run:41"]}
  ],
  "edges": [
    {"id": "e1", "type": "holds", "from": "agent:a1", "to": "seat:s1", "state": "ok", "owner": "chi", "evidence": ["run:41"]},
    {"id": "e2", "type": "authors", "from": "agent:a1", "to": "task:t1", "state": "ok", "owner": "chi", "evidence": ["run:41"]},
    {"id": "e3", "type": "reviews", "from": "agent:a2", "to": "task:t1", "state": "ok", "owner": "chi", "evidence": ["run:41"]},
    {"id": "e4", "type": "produces", "from": "agent:a1", "to": "artifact:r1", "state": "ok", "owner": "chi", "evidence": ["run:41"]},
    {"id": "e5", "type": "checks", "from": "gate:g1", "to": "task:t1", "state": "ok", "owner": "chi", "evidence": ["run:41"]}
  ]
}
```

## Verification

Run the tests from the skill folder:

```sh
python3 -m unittest discover -s tests -v
```

Expected: 13 tests, all `ok`.

Run the script on the example above. Expected: `signals` is empty, `summary.total`
is `0`, and the exit code is `0`.

Make one change: point the `reviews` edge at `agent:a1`. Run again. Expected:
`AT_RISK` on `task:t1`, `ORPHAN` on `agent:a2` (it loses its only edge), and
exit code `1`.

## Files

- `assets/graph.schema.json`: the node and edge shape. It is a JSON Schema
  2020-12 document.
- `scripts/signals.py`: the analyzer. `analyze(graph)` is pure; the command line
  reads a file or stdin.
- `tests/test_signals.py`: the unit tests. They use no network and no files
  outside the test process.
