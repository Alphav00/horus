#!/usr/bin/env python3
"""Derive deterministic signals from an agent ontology graph.

The function `analyze(graph)` is pure: it reads a dict and returns a dict. The
command line reads a JSON file (or stdin) and prints the same result.

Exit codes: 0 clean, 1 a signal or invalid input, 2 usage error.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

NODE_TYPES = {"agent", "seat", "task", "artifact", "gate", "signal"}
EDGE_TYPES = {"holds", "authors", "reviews", "repairs", "produces", "checks", "feeds", "blocks"}
CYCLE_EDGES = {"feeds", "blocks"}
MAX_CYCLE_DEPTH = 500


def _text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _evidence(value, field: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{field} must be a list of non-empty strings")
    return list(value)


def _node(raw, index: int) -> dict:
    if not isinstance(raw, dict):
        raise ValueError(f"nodes[{index}] must be an object")
    node_id = _text(raw.get("id"), f"nodes[{index}].id")
    node_type = _text(raw.get("type"), f"nodes[{index}].type")
    if node_type not in NODE_TYPES:
        raise ValueError(f"nodes[{index}].type {node_type!r} is not a node type")
    _text(raw.get("state"), f"nodes[{index}].state")
    _text(raw.get("owner"), f"nodes[{index}].owner")
    _evidence(raw.get("evidence"), f"nodes[{index}].evidence")
    if node_type == "artifact":
        for key in ("sha256", "expected_sha256"):
            if key in raw:
                _text(raw[key], f"nodes[{index}].{key}")
                if len(raw[key]) != 64 or any(ch not in "0123456789abcdef" for ch in raw[key]):
                    raise ValueError(f"nodes[{index}].{key} must be 64 lowercase hex characters")
    if node_type == "gate" and "required" in raw and not isinstance(raw["required"], bool):
        raise ValueError(f"nodes[{index}].required must be a boolean")
    return raw


def _edge(raw, index: int, node_ids: set[str]) -> dict:
    if not isinstance(raw, dict):
        raise ValueError(f"edges[{index}] must be an object")
    _text(raw.get("id"), f"edges[{index}].id")
    edge_type = _text(raw.get("type"), f"edges[{index}].type")
    if edge_type not in EDGE_TYPES:
        raise ValueError(f"edges[{index}].type {edge_type!r} is not an edge type")
    source = _text(raw.get("from"), f"edges[{index}].from")
    target = _text(raw.get("to"), f"edges[{index}].to")
    if source not in node_ids:
        raise ValueError(f"edges[{index}].from {source!r} is not a node")
    if target not in node_ids:
        raise ValueError(f"edges[{index}].to {target!r} is not a node")
    _text(raw.get("state"), f"edges[{index}].state")
    _text(raw.get("owner"), f"edges[{index}].owner")
    _evidence(raw.get("evidence"), f"edges[{index}].evidence")
    if edge_type == "feeds":
        for key in ("payload", "acceptance", "failure"):
            _text(raw.get(key), f"edges[{index}].{key}")
    return raw


def _cycle_from(start: str, adjacency: dict[str, list[str]]) -> list[str] | None:
    """Return one real cycle path reachable from start, or None."""
    path: list[str] = []
    on_path: dict[str, int] = {}
    done: set[str] = set()

    def walk(node: str, depth: int) -> list[str] | None:
        if depth > MAX_CYCLE_DEPTH or node in done:
            return None
        path.append(node)
        on_path[node] = len(path) - 1
        for nxt in sorted(adjacency.get(node, ())):
            if nxt in on_path:
                return path[on_path[nxt]:] + [nxt]
            found = walk(nxt, depth + 1)
            if found is not None:
                return found
        path.pop()
        on_path.pop(node, None)
        done.add(node)
        return None

    return walk(start, 0)


def analyze(graph: dict) -> dict:
    """Return the signals and summary for a graph. Raise ValueError on bad input."""
    if not isinstance(graph, dict):
        raise ValueError("graph must be an object")
    raw_nodes = graph.get("nodes")
    raw_edges = graph.get("edges", [])
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise ValueError("graph.nodes must be a non-empty list")
    if not isinstance(raw_edges, list):
        raise ValueError("graph.edges must be a list")

    nodes: list[dict] = []
    by_id: dict[str, dict] = {}
    all_ids: set[str] = set()
    for index, raw in enumerate(raw_nodes):
        node = _node(raw, index)
        if node["id"] in all_ids:
            raise ValueError(f"duplicate id {node['id']!r}")
        all_ids.add(node["id"])
        nodes.append(node)
        by_id[node["id"]] = node

    node_ids = set(by_id)
    edges: list[dict] = []
    for index, raw in enumerate(raw_edges):
        edge = _edge(raw, index, node_ids)
        if edge["id"] in all_ids:
            raise ValueError(f"duplicate id {edge['id']!r}")
        all_ids.add(edge["id"])
        edges.append(edge)

    incident: dict[str, list[dict]] = defaultdict(list)
    incoming: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for edge in edges:
        incident[edge["from"]].append(edge)
        incident[edge["to"]].append(edge)
        incoming[(edge["to"], edge["type"])].append(edge)

    found: dict[tuple[str, str], dict] = {}

    def add(node_id: str, code: str, detail: str, evidence: list[str]) -> None:
        key = (node_id, code)
        if key not in found:
            found[key] = {
                "node": node_id,
                "code": code,
                "detail": detail,
                "evidence": list(evidence),
            }
            return
        current = found[key]
        if detail not in current["detail"]:
            current["detail"] = f"{current['detail']}; {detail}"
        for item in evidence:
            if item not in current["evidence"]:
                current["evidence"].append(item)

    for node in nodes:
        if node["type"] == "signal":
            continue
        if not incident.get(node["id"]):
            add(node["id"], "ORPHAN", f"{node['type']} has no edge", ["no incident edge"])

    for node in nodes:
        if node["type"] != "task":
            continue
        if not incoming.get((node["id"], "reviews")):
            add(node["id"], "BLOCKED", "task has no reviewer", ["reviews"])

    for node in nodes:
        if node["type"] != "gate":
            continue
        if node.get("required", True) and node.get("state") == "failed":
            add(node["id"], "BLOCKED", "required gate failed", ["state=failed"])
            for edge in edges:
                if edge["type"] == "checks" and edge["from"] == node["id"]:
                    add(edge["to"], "BLOCKED", f"required gate failed: {node['id']}", [node["id"]])

    for node in nodes:
        if node["type"] not in {"task", "artifact"}:
            continue
        authors = {edge["from"] for edge in edges if edge["type"] == "authors" and edge["to"] == node["id"]}
        reviewers = {edge["from"] for edge in edges if edge["type"] == "reviews" and edge["to"] == node["id"]}
        repairers = {edge["from"] for edge in edges if edge["type"] == "repairs" and edge["to"] == node["id"]}
        same = sorted(authors & reviewers)
        if same:
            add(node["id"], "AT_RISK", "reviewer is the author", same)
        same = sorted(repairers & reviewers)
        if same:
            add(node["id"], "AT_RISK", "weaver is the auditor", same)

    for node in nodes:
        if node["type"] != "artifact":
            continue
        actual = node.get("sha256")
        expected = node.get("expected_sha256")
        if actual is None or expected is None:
            add(node["id"], "STALE", "artifact is missing a hash", ["sha256", "expected_sha256"])
        elif actual != expected:
            add(
                node["id"],
                "STALE",
                "artifact hash does not match its evidence",
                [f"sha256:{actual}", f"expected:{expected}"],
            )

    adjacency: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        if edge["type"] in CYCLE_EDGES:
            adjacency[edge["from"]].append(edge["to"])
    for start in sorted(adjacency):
        path = _cycle_from(start, adjacency)
        if path is None:
            continue
        evidence = " -> ".join(path)
        for member in path[:-1]:
            add(member, "CYCLE", "dependency cycle", [evidence])

    signals = sorted(found.values(), key=lambda item: (item["node"], item["code"]))
    for signal in signals:
        signal["evidence"] = sorted(set(signal["evidence"]))

    by_code: dict[str, int] = defaultdict(int)
    for signal in signals:
        by_code[signal["code"]] += 1

    return {
        "signals": signals,
        "summary": {
            "total": len(signals),
            "by_code": dict(sorted(by_code.items())),
            "nodes": len(nodes),
            "edges": len(edges),
        },
    }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in {"-h", "--help"}:
        print("usage: signals.py [graph.json]")
        return 0
    if len(args) > 1:
        print("usage: signals.py [graph.json]", file=sys.stderr)
        return 2
    try:
        if args and args[0] != "-":
            raw = Path(args[0]).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
        graph = json.loads(raw)
        report = analyze(graph)
    except (OSError, ValueError) as exc:
        print(f"signals: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if report["signals"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
