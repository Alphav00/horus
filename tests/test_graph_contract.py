"""Criterion-8 check for the governed-agent-graphs contract.

Reads the real graph-contract.yaml. It does not copy the contract; it asserts
the sections and field promises that criterion 8 needs.
"""

from __future__ import annotations

from pathlib import Path
import re

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "skill-export/governed-agent-graphs/references/graph-contract.yaml"
TEMPLATE = CONTRACT.with_name("graph-contract.template.yaml")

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
ARTIFACT_ORDER = ["install_trace", "atomic_install", "signed_trace", "evolution"]


@pytest.fixture(scope="module")
def contract() -> dict:
    assert CONTRACT.is_file(), f"missing contract: {CONTRACT}"
    return yaml.safe_load(CONTRACT.read_text(encoding="utf-8"))


def test_blank_template_is_gone() -> None:
    assert not TEMPLATE.exists(), f"blank template still present: {TEMPLATE}"


def test_no_template_tokens() -> None:
    text = CONTRACT.read_text(encoding="utf-8")
    for token in ("TODO", "FIXME", "XXX", "TBD", "lorem ipsum", "{{", "{%", "<%"):
        assert token not in text, f"template token found: {token}"
    assert not re.search(r"<[A-Za-z_][^>]*>", text), "angle-bracket placeholder found"
    assert "`unset` marks a field with no value in PR #312. No guess fills it." in text

    # `unset` is a documented no-value sentinel, not a leftover placeholder.
    # It is allowed only on these fields; a new `unset` fails this check.
    found: set[str] = set()

    def visit(value: object, path: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                visit(item, f"{path}.{key}" if path else str(key))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                visit(item, f"{path}[{index}]")
        elif value == "unset":
            found.add(path)

    visit(yaml.safe_load(text), "")
    assert found == {
        "limits.timeout",
        "loops.manifest_updater.budget.wall_time",
        "loops.release_policy.budget",
        "loops.skill_install.budget.wall_time",
    }


def test_artifacts_are_in_the_required_order(contract: dict) -> None:
    observability = contract["observability"]
    assert observability["artifact_order"] == ARTIFACT_ORDER
    keys = list(observability["artifacts"])
    index = {name: keys.index(name) for name in ARTIFACT_ORDER}
    assert (
        index["install_trace"]
        < index["atomic_install"]
        < index["signed_trace"]
        < index["evolution"]
    )


def test_install_trace_schema_and_field_contract(contract: dict) -> None:
    trace = contract["observability"]["artifacts"]["install_trace"]
    assert trace["artifact"] == "InstallTrace/v1"
    schema = trace["schema"]
    assert schema["additionalProperties"] is False
    assert len(schema["required"]) == len(TRACE_FIELDS)
    assert set(schema["required"]) == set(TRACE_FIELDS)
    assert set(trace["field_contract"]) == set(TRACE_FIELDS)
    for field, promise in trace["field_contract"].items():
        assert isinstance(promise, str) and promise.strip(), field
        assert any(
            verb in promise for verb in ("Guarantees", "Names", "Records")
        ), field
        assert "Prevents" in promise, field
    assert trace["guarantee"].strip()
    assert trace["prevents"].strip()
    assert trace["append_only"] is True
    assert trace["immutable_after_close"] is True
    assert "verify" in trace["recovery"].lower()
    assert "live version" in trace["recovery"].lower()
    assert "non-pass" in trace["recovery"].lower()
    assert "signed" in trace["guarantee"].lower()
    assert "missing" in trace["guarantee"].lower()
    assert "non-pass" in trace["guarantee"].lower()
    assert "unverifiable" in trace["prevents"].lower()


def test_atomic_install_has_rollback_and_fault_acceptance(contract: dict) -> None:
    atomic = contract["observability"]["artifacts"]["atomic_install"]
    keys = (
        "guarantee",
        "prevents",
        "staging",
        "commit",
        "rollback",
        "recovery",
        "trace_link",
        "acceptance",
        "check",
    )
    for key in keys:
        assert isinstance(atomic.get(key), str) and atomic[key].strip(), key
    assert "os.replace" in atomic["commit"]
    assert "symlink" in atomic["commit"].lower()
    assert "previous" in atomic["rollback"].lower()
    assert "signing" in atomic["rollback"].lower()
    assert "escalation" in atomic["rollback"].lower()
    assert "fault injection" in atomic["acceptance"].lower()
    assert "missing" in atomic["trace_link"].lower()
    assert "unverifiable" in atomic["trace_link"].lower()
    assert "not pass/installed" in atomic["trace_link"].lower()
    assert "signing failure" in atomic["trace_link"].lower()
    assert "does not write an unsigned trace" in atomic["trace_link"].lower()
    assert "escalat" in atomic["check"].lower()


def test_signed_trace_names_the_signature_and_key(contract: dict) -> None:
    signed = contract["observability"]["artifacts"]["signed_trace"]
    assert signed["record"] == "InstallTrace/v1"
    assert signed["algorithm"] == "Ed25519"
    assert signed["key_anchor"] == "release_signing_key"
    assert "record_sha256" in signed["signed_value"]
    keys = (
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
    )
    for key in keys:
        assert isinstance(signed.get(key), str) and signed[key].strip(), key
    assert "18" in signed["covered"]
    assert isinstance(signed["signature_schema"], dict)
    assert signed["signature_schema"]["additionalProperties"] is False
    assert signed["key_source"]["signing_key"].startswith("HORUS_TRACE_SIGNING_KEY")
    assert "HORUS_TRACE_PUBLIC_KEYS" in signed["key_source"]["public_keys"]
    assert "fail" in signed["key_source"]["fallback"].lower()
    rejection = signed["rejection_modes"]
    assert isinstance(rejection, list) and len(rejection) >= 8
    assert any("outcome" in item for item in rejection)
    assert any("timestamp" in item for item in rejection)
    assert any("truncated" in item for item in rejection)
    assert any("wrong" in item or "does not verify" in item for item in rejection)
    assert "escalat" in signed["failure"].lower()
    assert "rollback" in signed["failure"].lower()
    assert "escalation flag" in signed["failure"].lower()
    assert "signing failure" in signed["failure"].lower()
    assert "does not write an unsigned trace" in signed["failure"].lower()
    assert "signing failure" in signed["check"].lower()


def test_evolution_record_keeps_the_failure_link(contract: dict) -> None:
    evolution = contract["observability"]["artifacts"]["evolution"]
    assert evolution["artifact"] == "GraphEvolution/v1"
    required = evolution["schema"]["required"]
    for field in (
        "failure_it_addresses",
        "baseline_install_ids",
        "topology_diff",
        "approver",
    ):
        assert field in required
    assert evolution["schema"]["additionalProperties"] is False
    assert evolution["guarantee"].strip()
    assert evolution["prevents"].strip()


def test_design_graph_is_versioned(contract: dict) -> None:
    design = contract["observability"]["artifacts"]["design"]
    assert design["artifact"] == "DesignGraph/v1"
    assert design["version"].strip()
    assert design["change_rule"].strip()
    assert design["guarantee"].strip()
    assert design["prevents"].strip()


def test_anchors_and_root_objective(contract: dict) -> None:
    assert contract["root_objective"]["machine_revisable"] is False
    assert contract["root_objective"]["owner"].strip()
    assert contract["anchors"]
    for name, anchor in contract["anchors"].items():
        assert anchor["writable_by"] == [], name


def test_golden_ratio_schema_is_not_governance() -> None:
    text = CONTRACT.read_text(encoding="utf-8")
    for word in ("GoldenRatio", "harmonic_resonance", "1.61803398875"):
        assert word not in text
