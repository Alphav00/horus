---
name: governed-agent-graphs
description: Design or review governed multi-loop agent systems: derive each loop from a named failure, write the minimal graph contract (controls, reference owner, cadence, authority, typed edges, external anchors, frozen rules, human root objective), and avoid the known pitfalls.
---

# Designing governed multi-loop agent systems

Use this skill when you design, review, or repair a system where several agent loops (execute, evaluate, counter-metric, audit, policy, recovery) must stay grounded and governable.

The thesis comes from yh-yao/awesome-agent-graph-engineering (a curated map, not an industry standard): one loop is the atom of improvement, but a graph of loops is not safer by itself. Trust comes from typed edges, reference owners, independent anchors, frozen rules, and a human-owned root objective. Sources and unverified items are in `references/sources.md`.

## 1. Specify one loop before drawing a graph

Write these fields for the execution loop: controlled quality, reference (target), reference owner, measurement and its source, allowed actions, authority, cadence, budget, stop rule, escalation rule. If a field is missing, the loop cannot be reviewed or bounded.

## 2. Add a loop only for a failure you can name

| Failure | Loop to add |
| --- | --- |
| Metric gaming (Goodhart) | One independent counter-metric loop, sourced apart from the optimizer |
| Blindness upward (bad target) | Slower policy loop that owns the fast loop's reference |
| Conflict between loops | Arbitration loop with explicit trade-off authority |
| Measurement decay | Slower audit loop that checks metrics against external anchors |

Do not add loops for symmetry. Compare every addition with the single-loop baseline on quality, cost, latency, robustness, and safety.

## 3. Write the design graph

Write the contract in the shape of `references/graph-contract.yaml`, a filled worked example (the Horus skill-install gate, checked against lattice-edge code). Record each design or bounds change in an evolution file like `references/evolution.yaml`. Then run the checker, which enforces criterion 8 and the edge contract and fails on any `unset`, TODO or placeholder:

```
python3 scripts/check_contract.py path/to/graph-contract.yaml [--repo <checkout to compare constants>]
```

CI runs the checker without `--repo`, so it checks shape and placeholders only. Run `--repo` with a lattice-edge checkout to compare the frozen rules and timeouts against the code.

Then check the eight minimum criteria:

1. At least one loop controls, evaluates, audits, or governs agent behavior or an agent artifact.
2. More than one closed loop, each with controlled variable, reference, measurement, action policy, cadence, authority, and stop/escalation rule.
3. Explicit loop-to-loop edges (`feeds`, `watches`, `constrains`, `corrects`, `vetoes`, `arbitrates`, `owns_reference`, `grounds`). These are executable relationships, not presentation arrows.
4. Reference and cadence ownership: fast loops cannot silently rewrite targets, thresholds, or slower state.
5. Meaningful independence: a judging loop does not reuse the optimizer's model, context, metric, and evidence source.
6. External anchors and frozen rules: critical verdicts touch evidence the optimizing loops cannot manufacture, edit, or tune away.
7. Human-owned root objective: the graph marks who decides what "better" means and where machine authority ends.
8. Inspectable artifacts: the design graph and the actual run graph (or the generation policy and trace) can be versioned, evaluated, and changed on purpose.

Start with the smallest loop and edge that answers an observed failure. Justify every extra node and edge.

## 4. Treat edges as contracts

Every edge declares: payload or evidence schema, activation condition, authority effect, acceptance rule, and failure behavior (retry, fallback, escalate, halt). If two loops exchange free text with no schema, the edge is decoration.

## 5. Ground and freeze

- Anchors are outside the optimizers' write authority: executed tests, production outcomes, telemetry, human observation. Set `writable_by: []` and enforce it outside the agents.
- Frozen rules (held-out suites, approval thresholds, rollback limits) cannot be weakened by any optimizing loop.
- Independence is a property to verify, not to claim: a second opinion from the same model is not evidence.
- The root objective belongs to a named human role. Agents may optimize implementation, never the meaning of "better".

## 6. Run, trace, and compare

Keep three artifacts apart: the design graph (hypothesis), the run graph (evidence of one task or period), and the evolution record (why the design changed, with baselines and topology diff). Every field you add states what it guarantees and the failure it prevents. Ideas with no loop, reference owner or measurement source go under `non_governing_notes`, never in the governing sections. Trace at least: design version, loop id, cadence, reference version, measurement source, edge id, evidence version, action, authority, verdict, cost. Bound depth, fan-out, retries, tokens, cost, and wall time.

## Pitfalls

- More loops, more safety: false. A closed network of consistent reports can touch no reality.
- The same model as reviewer or auditor: self-confirmation, not verification.
- Storing frozen rules, anchors, or thresholds where optimizing agents can write them.
- Metric without a counter-metric; a reference without an owner.
- Fast loops rewriting slow references or thresholds (cadence thrash).
- Unbounded cycles, fan-out, or retries; no stop rule.
- Diagram as contract: arrows with no payload, authority effect, or failure behavior.
- Confusing a workflow DAG or a role pipeline with a governed loop graph.
- Audits that never settle against executed tests or live outcomes.
- Conflating design, run, and evolution artifacts, so the system cannot be reproduced.
- Hidden cost: edges that do not earn their traffic.

## Use with care

The repository's YAML syntax is illustrative; it says so itself. Define payload schemas separately and enforce immutability outside the graph. The linked sources are not all verified here: check each primary source before citing it as fact.
