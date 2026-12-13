#!/usr/bin/env python3
"""Criterion-8 conformance check for the filled governed-agent-graphs contract.

Reads the real graph-contract.yaml. It fails on missing or empty required
sections, placeholders, a wrong artifact order, missing field promises,
governing use of an excluded schema, an open payload schema, and any fixture
that a closed schema should accept or reject.

Every edge payload schema and the evolution schema must be closed:
``additionalProperties: false`` and a non-empty ``required`` list. The checker
validates one valid, one missing-field, and one extra-field fixture for each
payload and for the evolution record. A missing field and an extra field must
both fail, so the contract cannot silently accept either one.

Exit 0 = pass, 1 = failures on stdout.
"""

import json
import os
import re
import sys
import uuid
from datetime import date, datetime

import yaml

TOP = [
    "graph",
    "model",
    "root_objective",
    "limits",
    "anchors",
    "frozen_rules",
    "loops",
    "edges",
    "topology_constraints",
    "observability",
]
LOOP = [
    "status",
    "controls",
    "reference_owner",
    "measures",
    "actors",
    "actions",
    "cadence",
    "authority",
    "budget",
    "stop_when",
    "escalate_when",
    "independent_from",
]
EDGE = [
    "id",
    "from",
    "to",
    "type",
    "payload",
    "payload_schema",
    "activation",
    "authority_effect",
    "acceptance",
    "on_failure",
]
ARTIFACTS = ["design", "install_trace", "atomic_install", "signed_trace", "evolution"]
ORDER = ["install_trace", "atomic_install", "signed_trace", "evolution"]
TRACE_FIELDS = [
    "install_id",
    "design_version",
    "bounds_version",
    "skill_id",
    "manifest_version",
    "loop_id",
    "cadence",
    "reference_version",
    "measurement_source",
    "edge_id",
    "evidence_version",
    "action",
    "authority",
    "verdict",
    "cost_usd",
    "outcome",
    "started_at",
    "ended_at",
]
PAYLOADS = [
    "SkillPinFeed/v1",
    "ManifestIndex/v1",
    "PinnedDigest/v1",
    "TestResult/v1",
]
EVOLUTION = "GraphEvolution/v1"
FIXTURE_CASES = ("valid", "missing_field", "extra_field")
SCHEMA_KEYS = {
    "type",
    "required",
    "additionalProperties",
    "properties",
    "pattern",
    "format",
    "enum",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "items",
    "description",
}
ALLOWED_EMPTY = {"writable_by", "independent_from"}
ALLOWED_UNSET = {
    "limits.timeout",
    "loops.manifest_updater.budget.wall_time",
    "loops.release_policy.budget",
    "loops.skill_install.budget.wall_time",
}
EXCLUDED = ["golden_ratio", "harmonic_resonance", "GoldenRatio", "1.61803398875"]
PLACEHOLDER = re.compile(
    r"^\s*(unset|todo|tbd|fixme|placeholder|xxx|\?+|<[^>]*>|\{\{.*\}\})\s*$", re.I
)
STATUS = {"shipped", "proposed"}


class UniqueLoader(yaml.SafeLoader):
    pass


def _no_dupes(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


UniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dupes
)


def empty(value):
    return value is None or (isinstance(value, (str, list, dict)) and len(value) == 0)


def get(contract, dotted):
    for part in dotted.split("."):
        contract = (contract or {}).get(part)
    return contract


def walk(node, path, errs):
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if empty(value) and key not in ALLOWED_EMPTY:
                errs.append(f"empty value: {child}")
            walk(value, child, errs)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            walk(value, f"{path}[{index}]", errs)
    elif isinstance(node, str) and PLACEHOLDER.match(node):
        if path not in ALLOWED_UNSET:
            errs.append(f"placeholder value: {path} = {node!r}")


def need(data, keys, where, errs):
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            errs.append(f"missing: {where}.{key}")
        elif empty(data[key]) and key not in ALLOWED_EMPTY:
            errs.append(f"empty: {where}.{key}")


def schema_shape(schema, where, errs):
    """Reject a schema that would accept an extra field or hide a typo."""
    if not isinstance(schema, dict):
        errs.append(f"{where} must be a mapping")
        return
    for key in schema:
        if key not in SCHEMA_KEYS:
            errs.append(f"{where}: unknown schema keyword {key!r}")
    if "type" not in schema and "enum" not in schema:
        errs.append(f"{where} must name a type or an enum")
    if schema.get("type") == "object" or "properties" in schema:
        if schema.get("additionalProperties") is not False:
            errs.append(f"{where}.additionalProperties must be false")
        required = schema.get("required")
        if not isinstance(required, list) or not required:
            errs.append(f"{where}.required must be a non-empty list")
            required = []
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            errs.append(f"{where}.properties must be a non-empty mapping")
            props = {}
        for field in required:
            if field not in props:
                errs.append(f"{where}: required field {field!r} has no schema")
        for field, sub in props.items():
            schema_shape(sub, f"{where}.properties.{field}", errs)
    if isinstance(schema.get("items"), dict):
        schema_shape(schema["items"], f"{where}.items", errs)


def type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return False


def format_ok(value, fmt):
    if fmt == "date-time":
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            return datetime.fromisoformat(text).tzinfo is not None
        except ValueError:
            return False
    if fmt == "date":
        try:
            date.fromisoformat(value)
            return True
        except ValueError:
            return False
    if fmt == "uuid":
        try:
            uuid.UUID(value)
            return True
        except ValueError:
            return False
    return True


def validate(value, schema, where, errs):
    """Validate one value against the contract's JSON Schema subset."""
    if not isinstance(schema, dict):
        errs.append(f"{where}: schema is not a mapping")
        return
    expected = schema.get("type")
    if expected and not type_ok(value, expected):
        errs.append(f"{where}: expected {expected}, got {type(value).__name__}")
        return
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{where}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{where}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{where}: does not match {schema['pattern']}")
        if "format" in schema and not format_ok(value, schema["format"]):
            errs.append(f"{where}: is not a valid {schema['format']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{where}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{where}: above maximum {schema['maximum']}")
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for key in schema.get("required") or []:
            if key not in value:
                errs.append(f"{where}: missing field {key!r}")
        for key, item in value.items():
            if key in props:
                validate(item, props[key], f"{where}.{key}", errs)
            elif schema.get("additionalProperties") is False:
                errs.append(f"{where}: extra field {key!r}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errs.append(f"{where}: fewer than {schema['minItems']} items")
        items = schema.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                validate(item, items, f"{where}[{index}]", errs)


def fixture_schemas(contract, errs):
    """Map each required payload name to its closed schema in the contract."""
    schemas = {}
    edges = contract.get("edges")
    if not isinstance(edges, list):
        errs.append("contract.edges must be a list")
        edges = []
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict):
            continue
        name = edge.get("payload")
        if name not in PAYLOADS:
            errs.append(f"edges[{index}].payload {name!r} is not a known payload")
            continue
        if name in schemas:
            errs.append(f"edges[{index}].payload {name!r} is declared twice")
            continue
        schemas[name] = edge.get("payload_schema")
    for name in PAYLOADS:
        if name not in schemas:
            errs.append(f"no edge declares payload {name}")
            schemas[name] = {}
    evolution = get(contract, "observability.artifacts.evolution.schema") or {}
    if evolution.get("artifact") not in (None, EVOLUTION):
        errs.append(f"evolution schema artifact must be {EVOLUTION}")
    schemas[EVOLUTION] = evolution
    return schemas


def check_fixtures(directory, schemas, errs):
    """Run every valid, missing-field, and extra-field fixture."""
    if not os.path.isdir(directory):
        errs.append(f"fixtures: missing directory {directory}")
        return 0
    expected = set()
    checked = 0
    for name, schema in schemas.items():
        stem = name.replace("/", "-")
        for case in FIXTURE_CASES:
            filename = f"{stem}.{case}.json"
            expected.add(filename)
            path = os.path.join(directory, filename)
            if not os.path.isfile(path):
                errs.append(f"fixtures: missing {filename}")
                continue
            try:
                with open(path, encoding="utf-8") as handle:
                    data = json.load(handle)
            except (OSError, json.JSONDecodeError) as exc:
                errs.append(f"fixtures: {filename} is not readable JSON: {exc}")
                continue
            found = []
            validate(data, schema, name, found)
            if case == "valid":
                for item in found:
                    errs.append(f"fixtures: {filename} must pass: {item}")
            elif case == "missing_field":
                if not found:
                    errs.append(f"fixtures: {filename} must fail on a missing field")
                for item in found:
                    if "missing field" not in item:
                        errs.append(
                            f"fixtures: {filename} must fail only on a missing "
                            f"field: {item}"
                        )
            else:
                if not found:
                    errs.append(f"fixtures: {filename} must fail on an extra field")
                for item in found:
                    if "extra field" not in item:
                        errs.append(
                            f"fixtures: {filename} must fail only on an extra "
                            f"field: {item}"
                        )
            checked += 1
    for filename in sorted(os.listdir(directory)):
        if filename.endswith(".json") and filename not in expected:
            errs.append(f"fixtures: unexpected file {filename}")
    return checked


def main(path, fixtures):
    errs = []
    with open(path, encoding="utf-8") as handle:
        raw = handle.read()
    try:
        yaml.load(raw, Loader=UniqueLoader)
    except yaml.YAMLError as exc:
        errs.append(f"yaml: {exc}".replace("\n", " "))
    for number, line in enumerate(raw.splitlines(), 1):
        if re.search(r"\b(TODO|TBD|FIXME)\b", line):
            errs.append(f"line {number}: stub: {line.strip()}")
    contract = yaml.safe_load(raw)
    if not isinstance(contract, dict):
        errs.append("contract must be a mapping")
        contract = {}
    need(contract, TOP, "contract", errs)
    walk(contract, "", errs)

    nodes = set(contract.get("loops") or {}) | set(contract.get("anchors") or {})
    for name, loop in (contract.get("loops") or {}).items():
        need(loop, LOOP, f"loops.{name}", errs)
        if loop.get("status") not in STATUS:
            errs.append(f"loops.{name}.status must be one of {sorted(STATUS)}")

    ids = set()
    for index, edge in enumerate(contract.get("edges") or []):
        need(edge, EDGE, f"edges[{index}]", errs)
        for end in ("from", "to"):
            if edge.get(end) not in nodes:
                errs.append(
                    f"edges[{index}].{end} = {edge.get(end)} is not a loop or anchor"
                )
        ids.add(edge.get("id"))
        schema_shape(edge.get("payload_schema") or {}, f"edges[{index}].payload_schema", errs)

    topology = contract.get("topology_constraints") or {}
    for name in topology.get("required_grounding_path", []):
        if name not in nodes:
            errs.append(f"required_grounding_path names unknown node {name}")
    for name in topology.get("frozen_rules_cannot_be_weakened_by", []):
        if name not in (contract.get("loops") or {}):
            errs.append(
                f"frozen_rules_cannot_be_weakened_by names unknown loop {name}"
            )

    obs = contract.get("observability") or {}
    if obs.get("artifact_order") != ORDER:
        errs.append(
            f"observability.artifact_order must be {ORDER}, got {obs.get('artifact_order')}"
        )
    artifacts = obs.get("artifacts") or {}
    need(artifacts, ARTIFACTS, "observability.artifacts", errs)
    for name in ARTIFACTS:
        need(
            artifacts.get(name),
            ["guarantee", "prevents", "check"],
            f"observability.artifacts.{name}",
            errs,
        )

    trace = artifacts.get("install_trace") or {}
    schema = trace.get("schema") or {}
    required = schema.get("required") or []
    field_contract = trace.get("field_contract") or {}
    if len(required) != 18 or set(required) != set(TRACE_FIELDS):
        errs.append("install_trace.schema.required must be the 18 fields")
    if set(field_contract) != set(TRACE_FIELDS):
        errs.append("install_trace.field_contract must name every field")
    for field, promise in field_contract.items():
        if not isinstance(promise, str) or not promise.strip():
            errs.append(f"install_trace.field_contract.{field} is empty")
        elif (
            not any(verb in promise for verb in ("Guarantees", "Names", "Records"))
            or "Prevents" not in promise
        ):
            errs.append(
                f"install_trace.field_contract.{field} must name a guarantee and a prevented failure"
            )
    if trace.get("append_only") is not True:
        errs.append("install_trace.append_only must be true")
    if trace.get("immutable_after_close") is not True:
        errs.append("install_trace.immutable_after_close must be true")
    for key in ("recovery", "guarantee", "prevents"):
        if not str(trace.get(key, "")).strip():
            errs.append(f"install_trace.{key} is empty")
    recovery = str(trace.get("recovery", "")).lower()
    for token in ("verify", "live version", "non-pass"):
        if token not in recovery:
            errs.append(f"install_trace.recovery must name {token}")
    guarantee = str(trace.get("guarantee", "")).lower()
    for token in ("signed", "missing", "non-pass"):
        if token not in guarantee:
            errs.append(f"install_trace.guarantee must name {token}")
    if "unverifiable" not in str(trace.get("prevents", "")).lower():
        errs.append("install_trace.prevents must name unverifiable")

    bounds = get(
        contract,
        "observability.artifacts.install_trace.schema.properties.bounds_version",
    ) or {}
    if bounds.get("type") != "integer":
        errs.append(
            "observability.artifacts.install_trace.schema.properties.bounds_version.type must be integer"
        )

    atomic = artifacts.get("atomic_install") or {}
    for key in (
        "guarantee",
        "prevents",
        "staging",
        "commit",
        "rollback",
        "recovery",
        "trace_link",
        "acceptance",
        "check",
    ):
        if not str(atomic.get(key, "")).strip():
            errs.append(f"atomic_install.{key} is empty")
    commit = str(atomic.get("commit", ""))
    if "os.replace" not in commit:
        errs.append("atomic_install.commit must use os.replace")
    if "symlink" not in commit.lower():
        errs.append("atomic_install.commit must name symlink")
    rollback = str(atomic.get("rollback", "")).lower()
    for token in ("previous", "signing", "escalation"):
        if token not in rollback:
            errs.append(f"atomic_install.rollback must name {token}")
    if "fault injection" not in str(atomic.get("acceptance", "")).lower():
        errs.append("atomic_install.acceptance must name fault injection")
    trace_link = str(atomic.get("trace_link", "")).lower()
    for token in (
        "missing",
        "unverifiable",
        "not pass/installed",
        "signing failure",
        "does not write an unsigned trace",
    ):
        if token not in trace_link:
            errs.append(f"atomic_install.trace_link must name {token}")
    if "escalat" not in str(atomic.get("check", "")).lower():
        errs.append("atomic_install.check must name escalation")

    signed = artifacts.get("signed_trace") or {}
    if signed.get("record") != "InstallTrace/v1":
        errs.append("signed_trace.record must be InstallTrace/v1")
    if signed.get("algorithm") != "Ed25519":
        errs.append("signed_trace.algorithm must be Ed25519")
    if signed.get("key_anchor") != "release_signing_key":
        errs.append("signed_trace.key_anchor must be release_signing_key")
    if "record_sha256" not in str(signed.get("signed_value", "")):
        errs.append("signed_trace.signed_value must name record_sha256")
    for key in (
        "signature_file",
        "signed_value",
        "canonical_bytes",
        "encoding",
        "covered",
        "key_anchor",
        "key_id",
        "provisional",
        "verify",
        "failure",
        "guarantee",
        "prevents",
        "check",
    ):
        if not str(signed.get(key, "")).strip():
            errs.append(f"signed_trace.{key} is empty")
    if "18" not in str(signed.get("covered", "")):
        errs.append("signed_trace.covered must name 18 fields")
    signature_schema = signed.get("signature_schema") or {}
    if signature_schema.get("additionalProperties") is not False:
        errs.append("signed_trace.signature_schema.additionalProperties must be false")
    key_source = signed.get("key_source") or {}
    if not str(key_source.get("signing_key", "")).startswith(
        "HORUS_TRACE_SIGNING_KEY"
    ):
        errs.append(
            "signed_trace.key_source.signing_key must name HORUS_TRACE_SIGNING_KEY"
        )
    if "HORUS_TRACE_PUBLIC_KEYS" not in str(key_source.get("public_keys", "")):
        errs.append(
            "signed_trace.key_source.public_keys must name HORUS_TRACE_PUBLIC_KEYS"
        )
    if "fail" not in str(key_source.get("fallback", "")).lower():
        errs.append("signed_trace.key_source.fallback must fail closed")
    rejection = signed.get("rejection_modes") or []
    if not isinstance(rejection, list) or len(rejection) < 8:
        errs.append("signed_trace.rejection_modes must list at least 8")
    for token in ("outcome", "timestamp", "truncated"):
        if not any(token in str(item) for item in rejection):
            errs.append(f"signed_trace.rejection_modes must name {token}")
    if not any(
        "wrong" in str(item) or "does not verify" in str(item) for item in rejection
    ):
        errs.append("signed_trace.rejection_modes must name a wrong key")
    failure = str(signed.get("failure", "")).lower()
    check = str(signed.get("check", "")).lower()
    for key, value in (("failure", failure), ("check", check)):
        if "escalat" not in value:
            errs.append(f"signed_trace.{key} must name escalation")
    if "rollback" not in failure:
        errs.append("signed_trace.failure must name rollback")
    if "escalation flag" not in failure:
        errs.append("signed_trace.failure must name escalation flag")
    if "signing failure" not in failure:
        errs.append("signed_trace.failure must name signing failure")
    if "does not write an unsigned trace" not in failure:
        errs.append("signed_trace.failure must say it does not write an unsigned trace")
    if "signing failure" not in check:
        errs.append("signed_trace.check must name signing failure")

    evolution = artifacts.get("evolution") or {}
    if evolution.get("artifact") != EVOLUTION:
        errs.append(f"evolution.artifact must be {EVOLUTION}")
    evolution_schema = evolution.get("schema") or {}
    for field in (
        "failure_it_addresses",
        "baseline_install_ids",
        "topology_diff",
        "approver",
    ):
        if field not in (evolution_schema.get("required") or []):
            errs.append(f"evolution.schema.required must name {field}")
    if evolution_schema.get("additionalProperties") is not False:
        errs.append("evolution.schema.additionalProperties must be false")

    design = artifacts.get("design") or {}
    if design.get("artifact") != "DesignGraph/v1":
        errs.append("design.artifact must be DesignGraph/v1")
    for key in ("version", "change_rule", "guarantee", "prevents"):
        if not str(design.get(key, "")).strip():
            errs.append(f"design.{key} is empty")

    root = contract.get("root_objective") or {}
    if root.get("machine_revisable") is not False:
        errs.append("root_objective.machine_revisable must be false")
    if not str(root.get("owner", "")).strip():
        errs.append("root_objective.owner is empty")
    for name, anchor in (contract.get("anchors") or {}).items():
        if anchor.get("writable_by") != []:
            errs.append(f"anchors.{name}.writable_by must be []")

    governing = {
        key: value for key, value in contract.items() if key != "non_governing_notes"
    }
    dump = yaml.safe_dump(governing)
    for token in EXCLUDED:
        if token in dump:
            errs.append(f"excluded schema {token} appears in a governing section")

    schemas = fixture_schemas(contract, errs)
    checked = check_fixtures(fixtures, schemas, errs)

    if errs:
        print(f"FAIL {path}: {len(errs)} problem(s)")
        for err in errs:
            print("  -", err)
        return 1
    print(
        f"PASS {path}: {len(TOP)} sections, {len(contract.get('loops') or {})} loops, "
        f"{len(ids)} edges, criterion 8 {ORDER}, "
        f"{len(schemas)} payload schemas, {checked} fixtures"
    )
    return 0


def parse_args(argv):
    path = None
    fixtures = None
    index = 0
    while index < len(argv):
        if argv[index] == "--fixtures":
            if index + 1 >= len(argv):
                raise SystemExit("--fixtures needs a directory")
            fixtures = argv[index + 1]
            index += 2
        else:
            path = argv[index]
            index += 1
    here = os.path.dirname(os.path.abspath(__file__))
    if path is None:
        path = os.path.join(here, "..", "references", "graph-contract.yaml")
    if fixtures is None:
        fixtures = os.path.join(here, "..", "tests", "fixtures", "payloads")
    return path, fixtures


if __name__ == "__main__":
    target, fixture_dir = parse_args(sys.argv[1:])
    sys.exit(main(target, fixture_dir))
