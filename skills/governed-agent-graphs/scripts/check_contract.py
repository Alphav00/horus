#!/usr/bin/env python3
"""Criterion 8 conformance check for a governed-agent-graphs contract.

Reads the real graph-contract.yaml (and the evolution record it names) and fails on:
missing or empty required sections and fields, placeholder values (unset, TODO, TBD, ...),
edges without activation / authority_effect / acceptance / on_failure, observability
sections without guarantees and prevents, governing use of excluded schemas, and
design/bounds versions that the evolution record does not define.

With --repo <lattice-edge checkout>, also compares frozen_rules and the timeouts with the
constants in the Kotlin source, so a value that drifts from the code fails.

Usage: python3 check_contract.py [path/to/graph-contract.yaml] [--repo <lattice-edge checkout>]
Exit 0 = pass, 1 = failures listed on stdout.
"""
import os, re, sys
import yaml

PLACEHOLDER = re.compile(r"^\s*(unset|todo|tbd|fixme|placeholder|xxx|\?+|<[^>]*>|\{\{.*\}\})\s*$", re.I)
TOP = ["graph", "model", "design_version", "bounds_version", "root_objective", "limits", "anchors",
       "frozen_rules", "loops", "edges", "topology_constraints", "observability"]
LOOP = ["status", "controls", "reference_owner", "measures", "actors", "actions", "cadence",
        "authority", "budget", "stop_when", "escalate_when", "independent_from"]
EDGE = ["id", "from", "to", "type", "payload", "payload_schema", "activation", "authority_effect",
        "acceptance", "on_failure"]
OBS = ["install_trace", "atomic_install", "trace_signing"]  # criterion 8 order
ARTIFACTS = ["design", "run", "evolution"]
EXCLUDED = ["golden_ratio", "harmonic_resonance"]
STATUS = {"shipped", "proposed"}
ALLOWED_EMPTY = {"writable_by", "independent_from"}  # an empty list here is a statement, not a gap

class UniqueLoader(yaml.SafeLoader):
    pass

def _no_dupes(loader, node, deep=False):
    seen = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", k.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dupes)

CODE = {  # contract path -> (kotlin file, regex whose group 1 is the value)
    "frozen_rules.max_files.value": ("core/src/main/kotlin/dev/lattice/edge/horus/SkillManifest.kt", r"MAX_FILES = (\d+)"),
    "frozen_rules.max_file_bytes.value": ("core/src/main/kotlin/dev/lattice/edge/horus/SkillManifest.kt", r"MAX_FILE_BYTES = ([\d* L]+)"),
    "frozen_rules.max_total_bytes.value": ("core/src/main/kotlin/dev/lattice/edge/horus/SkillManifest.kt", r"MAX_TOTAL_BYTES = ([\d* L]+)"),
    "frozen_rules.max_zip_entries.value": ("core/src/main/kotlin/dev/lattice/edge/horus/SkillManifest.kt", r"MAX_ENTRIES = (\d+)"),
    "limits.timeout.connect_seconds": ("core/src/main/kotlin/dev/lattice/edge/horus/HorusClient.kt", r"connectTimeout\((\d+), TimeUnit.SECONDS"),
    "limits.timeout.read_seconds": ("core/src/main/kotlin/dev/lattice/edge/horus/HorusClient.kt", r"readTimeout\((\d+), TimeUnit.SECONDS"),
}

def get(c, dotted):
    for part in dotted.split("."):
        c = (c or {}).get(part)
    return c

def check_code(c, repo, errs):
    for dotted, (rel, rx) in CODE.items():
        f = os.path.join(repo, rel)
        m = re.search(rx, open(f, encoding="utf-8").read()) if os.path.isfile(f) else None
        if not m:
            errs.append(f"code value not found for {dotted} in {rel}")
            continue
        code_val = 1
        for factor in m.group(1).replace("L", "").split("*"):
            code_val *= int(factor)
        if get(c, dotted) != code_val:
            errs.append(f"{dotted} = {get(c, dotted)} but {rel} says {code_val}")

def empty(v):
    return v is None or (isinstance(v, (str, list, dict)) and len(v) == 0)

def walk(node, path, errs):
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if empty(v) and k not in ALLOWED_EMPTY:
                errs.append(f"empty value: {p}")
            walk(v, p, errs)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", errs)
    elif isinstance(node, str) and PLACEHOLDER.match(node):
        errs.append(f"placeholder value: {path} = {node!r}")

def need(d, keys, where, errs):
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            errs.append(f"missing: {where}.{k}")
        elif empty(d[k]) and k not in ALLOWED_EMPTY:
            errs.append(f"empty: {where}.{k}")

def main(path, repo=None):
    errs = []
    raw = open(path, encoding="utf-8").read()
    try:
        yaml.load(raw, Loader=UniqueLoader)
    except yaml.YAMLError as e:
        errs.append(f"yaml: {e}".replace("\n", " "))
    for n, line in enumerate(raw.splitlines(), 1):
        code = line.split("#", 1)[0]
        if re.search(r"\b(TODO|TBD|FIXME)\b", line) or re.search(r":\s*unset\b", code):
            errs.append(f"line {n}: stub or unset: {line.strip()}")
    c = yaml.safe_load(raw)
    need(c, TOP, "contract", errs)
    for k in ("design_version", "bounds_version"):
        if k in c and not isinstance(c[k], int):
            errs.append(f"{k} must be an integer, got {type(c[k]).__name__}")
    walk(c, "", errs)
    nodes = set(c.get("loops") or {}) | set(c.get("anchors") or {})
    for name, loop in (c.get("loops") or {}).items():
        need(loop, LOOP, f"loops.{name}", errs)
        if loop.get("status") not in STATUS:
            errs.append(f"loops.{name}.status must be one of {sorted(STATUS)}")
    ids = set()
    for i, e in enumerate(c.get("edges") or []):
        need(e, EDGE + ["status"], f"edges[{i}]", errs)
        if e.get("status") not in STATUS:
            errs.append(f"edges[{i}].status must be one of {sorted(STATUS)}")
        for end in ("from", "to"):
            if e.get(end) not in nodes:
                errs.append(f"edges[{i}].{end} = {e.get(end)} is not a loop or anchor")
        ids.add(e.get("id"))
        sch = e.get("payload_schema") or {}
        for f in sch.get("required", []):
            if f not in (sch.get("properties") or {}):
                errs.append(f"edges[{i}] ({e.get('id')}): required field {f} has no schema")
    topo = c.get("topology_constraints") or {}
    for n in topo.get("required_grounding_path", []):
        if n not in nodes:
            errs.append(f"required_grounding_path names unknown node {n}")
    for n in topo.get("frozen_rules_cannot_be_weakened_by", []):
        if n not in (c.get("loops") or {}):
            errs.append(f"frozen_rules_cannot_be_weakened_by names unknown loop {n}")
    obs = c.get("observability") or {}
    present = [k for k in obs if k in OBS]
    if present != OBS:
        errs.append(f"observability order must be {OBS}, got {present}")
    for k in OBS:
        need(obs.get(k), ["status", "guarantees", "prevents", "verified_by" if k != "trace_signing" else "check"], f"observability.{k}", errs)
        if (obs.get(k) or {}).get("status") not in STATUS:
            errs.append(f"observability.{k}.status must be one of {sorted(STATUS)}")
    if repo:
        check_code(c, repo, errs)
    need(obs.get("artifacts"), ARTIFACTS, "observability.artifacts", errs)
    for eid in obs.get("run_trace_edges", []):
        if eid not in ids:
            errs.append(f"run_trace_edges names unknown edge {eid}")
    if set(obs.get("run_trace_edges", [])) != ids:
        errs.append("run_trace_edges must list every edge")
    lim = (c.get("limits") or {}).get("timeout")
    if isinstance(lim, dict):
        need(lim, ["guarantees", "prevents"], "limits.timeout", errs)
    governing = {k: v for k, v in c.items() if k != "non_governing_notes"}
    if any(x in yaml.safe_dump(governing) for x in EXCLUDED):
        errs.append("excluded schema (golden_ratio / harmonic_resonance) appears in a governing section")
    evo_rel = str((obs.get("artifacts") or {}).get("evolution", ""))
    evo_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(path))), evo_rel)
    if not os.path.isfile(evo_path):
        errs.append(f"evolution record not found: {evo_rel}")
    else:
        evo = yaml.safe_load(open(evo_path, encoding="utf-8"))
        walk(evo, "evolution", errs)
        pairs = {(e.get("design_version"), e.get("bounds_version")) for e in evo.get("entries", [])}
        if (c.get("design_version"), c.get("bounds_version")) not in pairs:
            errs.append("evolution record has no entry for this design_version + bounds_version")
        for e in evo.get("entries", []):
            need(e, ["design_version", "bounds_version", "date", "source", "bounds", "change", "reason", "approved_by"],
                 f"evolution v{e.get('design_version')}", errs)
            fr = c.get("frozen_rules") or {}
            if e.get("bounds_version") == c.get("bounds_version"):
                for k, v in (e.get("bounds") or {}).items():
                    if (fr.get(k) or {}).get("value") != v:
                        errs.append(f"evolution v{e.get('design_version')} bound {k}={v} != frozen_rules.{k}")
    if errs:
        print(f"FAIL {path}: {len(errs)} problem(s)")
        for e in errs:
            print("  -", e)
        return 1
    print(f"PASS {path}{' (values checked against ' + repo + ')' if repo else ''}: {len(TOP)} sections, {len(c['loops'])} loops, {len(ids)} edges, "
          f"criterion 8 {OBS} + artifacts {ARTIFACTS}, evolution v{c['design_version']}/b{c['bounds_version']}")
    return 0

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    args = sys.argv[1:]
    if "-h" in args or "--help" in args:
        print(__doc__)
        sys.exit(0)
    repo = None
    if "--repo" in args:
        i = args.index("--repo"); repo = args[i + 1]; del args[i:i + 2]
    sys.exit(main(args[0] if args else os.path.join(here, "..", "references", "graph-contract.yaml"), repo))
