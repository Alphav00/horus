#!/usr/bin/env python3
"""Deterministic code review gate for the Horus lighthouse.

The review function is pure: the same request gives the same result. It checks
the fixed gate order in the skill spec and returns a verdict, findings and
checks. The command line reads a JSON file or stdin and writes JSON to stdout.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

FORBIDDEN = (
    "TODO",
    "FIXME",
    "TBD",
    "XXX",
    "PLACEHOLDER",
    "CHANGEME",
    "@Disabled",
    "@Ignore",
    "xit(",
    "xdescribe(",
    "|| true",
    "set +e",
    "{" * 2,
    "<" + "insert",
)
PLACEHOLDER_TOKENS = ("{" * 2, "<" + "insert", "PLACEHOLDER")
SKIP_TOKENS = ("@Disabled", "@Ignore", "xit(", "xdescribe(")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HUNK = re.compile(r"\\+(\\d+)(?:,\\d+)?")

REQUEST_KEYS = {
    "author",
    "reviewer",
    "base_green",
    "tests",
    "files",
    "gates",
    "diff",
    "diff_files",
    "forbidden_hits",
    "allow",
}
TESTS_KEYS = {"command", "ran", "failed", "errors", "skipped", "ok"}
FILE_KEYS = {"path", "bytes", "sha256", "declared", "root"}
GATE_KEYS = {"name", "ok", "detail"}
HIT_KEYS = {"path", "token", "line"}
ALLOW_KEYS = {"path", "token"}

USAGE = "usage: review_gate.py [request.json]"


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _nonneg(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _finding(code: str, level: str, detail: str, evidence: str, block: bool = False) -> dict[str, Any]:
    return {
        "code": code,
        "level": level,
        "detail": detail,
        "evidence": evidence,
        "block": block,
    }


def _invalid(field: str, detail: str) -> dict[str, Any]:
    return _finding("INVALID_INPUT", "BLOCK", detail, field, True)


def _allowed(allow: list[Any], path: str, token: str) -> bool:
    for entry in allow:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("path") or "") == path and str(entry.get("token") or "") == token:
            return True
    return False


def _classify(path: str, line: int, token: str) -> dict[str, Any]:
    evidence = f"{path}:{line}: {token}" if line else f"{path}: {token}"
    if token in PLACEHOLDER_TOKENS:
        return _finding("PLACEHOLDER", "BLOCK", f"placeholder token {token!r}", evidence, True)
    if token in SKIP_TOKENS:
        return _finding("SKIPPED_TEST", "BLOCK", f"skipped test token {token!r}", evidence, True)
    return _finding("FORBIDDEN_TOKEN", "HIGH", f"forbidden token {token!r}", evidence, False)


def _header_path(raw: str) -> str | None:
    """Return the path in a `---` or `+++` header, unquoted."""
    value = raw[4:].strip()
    if "\t" in value:
        value = value.split("\t", 1)[0].strip()
    if value == "/dev/null":
        return None
    try:
        parts = shlex.split(value)
    except ValueError:
        parts = [value]
    if not parts:
        return None
    path = parts[0]
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path or None


def _git_paths(raw: str) -> list[str]:
    """Return both paths in a `diff --git` line, unquoted."""
    try:
        parts = shlex.split(raw)
    except ValueError:
        parts = raw.split(" ")
    paths: list[str] = []
    for part in parts[2:]:
        if part == "/dev/null":
            continue
        if part.startswith(("a/", "b/")):
            part = part[2:]
        if part:
            paths.append(part)
    return paths


def _parse_added(diff: str) -> list[tuple[str, int, str]]:
    """Return (path, new line number, text) for each added diff line."""
    path = ""
    new_line = 0
    in_hunk = False
    added: list[tuple[str, int, str]] = []
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            paths = _git_paths(raw)
            if paths:
                path = paths[-1]
            new_line = 0
            in_hunk = False
            continue
        if not in_hunk and raw.startswith("+++ "):
            value = _header_path(raw)
            if value:
                path = value
            continue
        if not in_hunk and raw.startswith("--- "):
            continue
        if raw.startswith("@@"):
            match = HUNK.search(raw)
            new_line = int(match.group(1)) if match else 0
            in_hunk = True
            continue
        if raw.startswith("+"):
            if not in_hunk and raw.startswith("+++"):
                continue
            added.append((path, new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith("\\"):
            continue
        elif new_line:
            new_line += 1
    return added


def _diff_paths(diff: str) -> set[str]:
    """Return every path named in a diff header, plain or git."""
    paths: set[str] = set()
    in_hunk = False
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            paths.update(_git_paths(raw))
            in_hunk = False
            continue
        if not in_hunk and (raw.startswith("--- ") or raw.startswith("+++ ")):
            value = _header_path(raw)
            if value:
                paths.add(value)
            continue
        if raw.startswith("@@"):
            in_hunk = True
            continue
    return paths


def _scan_diff(diff: str, allow: list[Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for path, line, text in _parse_added(diff):
        for token in FORBIDDEN:
            if token in text and not _allowed(allow, path, token):
                findings.append(_classify(path, line, token))
    return findings


def _explicit_hits(hits: list[Any], allow: list[Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, hit in enumerate(hits):
        where = f"forbidden_hits[{index}]"
        if not isinstance(hit, dict):
            findings.append(_invalid(where, "the hit is not an object"))
            continue
        unknown = sorted(set(hit) - HIT_KEYS)
        if unknown:
            findings.append(_invalid(where, "unknown hit field(s): " + ", ".join(unknown)))
            continue
        path = hit.get("path")
        token = hit.get("token")
        if not _text(path):
            findings.append(_invalid(f"{where}.path", "path must be a non-empty string"))
            continue
        if not _text(token) or token not in FORBIDDEN:
            findings.append(_invalid(f"{where}.token", "token must be a default forbidden token"))
            continue
        line = hit.get("line", 0)
        if not _nonneg(line):
            findings.append(_invalid(f"{where}.line", "line must be a non-negative integer"))
            continue
        if _allowed(allow, path, token):
            continue
        findings.append(_classify(path, line, token))
    return findings


def _check_receipts(files: list[Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(files):
        where = f"files[{index}]"
        if not isinstance(item, dict):
            findings.append(_invalid(where, "the file entry is not an object"))
            continue
        unknown = sorted(set(item) - FILE_KEYS)
        if unknown:
            findings.append(_invalid(where, "unknown file field(s): " + ", ".join(unknown)))
            continue
        path = item.get("path")
        if not _text(path):
            findings.append(_invalid(f"{where}.path", "path must be a non-empty string"))
            continue
        declared = item.get("declared")
        if not isinstance(declared, bool):
            findings.append(_invalid(f"{where}.declared", "declared must be true or false"))
            continue
        if not declared:
            findings.append(_finding("UNDECLARED_FILE", "BLOCK", "the file is not declared", path, True))
            continue
        recorded_bytes = item.get("bytes")
        if not _nonneg(recorded_bytes):
            findings.append(
                _finding("RECEIPT_MISMATCH", "BLOCK", "bytes is not a non-negative integer", path, True)
            )
            continue
        recorded_sha = item.get("sha256")
        if not _text(recorded_sha) or not HEX64.match(recorded_sha):
            findings.append(
                _finding("RECEIPT_MISMATCH", "BLOCK", "sha256 is not 64 lowercase hex characters", path, True)
            )
            continue
        root = item.get("root")
        if root is None:
            findings.append(
                _finding("UNVERIFIED_RECEIPT", "BLOCK", "a receipt needs a root to verify the file", path, True)
            )
            continue
        if not _text(root):
            findings.append(_invalid(f"{where}.root", "root must be a non-empty string"))
            continue
        root_path = Path(str(root)).resolve()
        candidate = (root_path / path).resolve()
        if candidate != root_path and root_path not in candidate.parents:
            findings.append(_finding("INVALID_PATH", "BLOCK", "the file path leaves the root", path, True))
            continue
        try:
            data = candidate.read_bytes()
        except OSError as exc:
            findings.append(
                _finding("RECEIPT_MISMATCH", "BLOCK", f"cannot read the file: {exc.__class__.__name__}", path, True)
            )
            continue
        actual_sha = hashlib.sha256(data).hexdigest()
        if len(data) != recorded_bytes or actual_sha != recorded_sha:
            findings.append(
                _finding(
                    "RECEIPT_MISMATCH",
                    "BLOCK",
                    f"bytes {len(data)} or sha256 {actual_sha[:12]} do not match",
                    path,
                    True,
                )
            )
    return findings


def _validate_tests(tests: Any) -> tuple[bool, list[dict[str, Any]]]:
    if not isinstance(tests, dict):
        return False, [_invalid("tests", "tests must be an object")]
    findings: list[dict[str, Any]] = []
    unknown = sorted(set(tests) - TESTS_KEYS)
    if unknown:
        findings.append(_invalid("tests", "unknown test field(s): " + ", ".join(unknown)))
    if not _text(tests.get("command")):
        findings.append(_invalid("tests.command", "command must be a non-empty string"))
    for field in ("ran", "failed", "errors"):
        if not _nonneg(tests.get(field)):
            findings.append(_invalid(f"tests.{field}", f"{field} must be a non-negative integer"))
    if not _nonneg(tests.get("skipped", 0)):
        findings.append(_invalid("tests.skipped", "skipped must be a non-negative integer"))
    if not isinstance(tests.get("ok"), bool):
        findings.append(_invalid("tests.ok", "ok must be true or false"))
    return not findings, findings


def _validate_gates(gates: Any) -> tuple[bool, list[dict[str, str]], list[dict[str, Any]]]:
    if not isinstance(gates, list) or not gates:
        return False, [], [_invalid("gates", "gates must be a non-empty list")]
    findings: list[dict[str, Any]] = []
    bad: list[dict[str, str]] = []
    for index, gate in enumerate(gates):
        where = f"gates[{index}]"
        if not isinstance(gate, dict):
            findings.append(_invalid(where, "the gate is not an object"))
            continue
        unknown = sorted(set(gate) - GATE_KEYS)
        if unknown:
            findings.append(_invalid(where, "unknown gate field(s): " + ", ".join(unknown)))
            continue
        name = gate.get("name")
        if not _text(name):
            findings.append(_invalid(f"{where}.name", "name must be a non-empty string"))
            continue
        if not isinstance(gate.get("ok"), bool):
            findings.append(_invalid(f"{where}.ok", "ok must be true or false"))
            continue
        if not isinstance(gate.get("detail"), str):
            findings.append(_invalid(f"{where}.detail", "detail must be a string"))
            continue
        if gate["ok"] is False:
            bad.append({"name": name, "detail": gate["detail"] or "failed"})
    return not findings, bad, findings


def _validate_allow(allow: Any) -> tuple[bool, list[dict[str, Any]]]:
    if not isinstance(allow, list):
        return False, [_invalid("allow", "allow must be a list")]
    findings: list[dict[str, Any]] = []
    for index, entry in enumerate(allow):
        where = f"allow[{index}]"
        if not isinstance(entry, dict):
            findings.append(_invalid(where, "the allow entry is not an object"))
            continue
        unknown = sorted(set(entry) - ALLOW_KEYS)
        if unknown:
            findings.append(_invalid(where, "unknown allow field(s): " + ", ".join(unknown)))
            continue
        if not _text(entry.get("path")):
            findings.append(_invalid(f"{where}.path", "path must be a non-empty string"))
        if not _text(entry.get("token")):
            findings.append(_invalid(f"{where}.token", "token must be a non-empty string"))
    return not findings, findings


def _finalize(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        unique.setdefault((finding["code"], finding["evidence"]), finding)
    ordered = [unique[key] for key in sorted(unique)]
    return [
        {
            "id": f"H{index}",
            "level": finding["level"],
            "code": finding["code"],
            "detail": finding["detail"],
            "evidence": finding["evidence"],
        }
        for index, finding in enumerate(ordered, 1)
    ]


def review(request: dict[str, Any]) -> dict[str, Any]:
    """Return the fixed verdict, findings and checks for one review request."""
    if not isinstance(request, dict):
        raise ValueError("request must be a JSON object")

    findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str) -> bool:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    unknown = sorted(set(request) - REQUEST_KEYS)
    if unknown:
        findings.append(_invalid("request", "unknown field(s): " + ", ".join(unknown)))

    author = request.get("author")
    reviewer = request.get("reviewer")
    if not _text(author) or not _text(reviewer):
        findings.append(_invalid("author/reviewer", "author and reviewer must be non-empty strings"))
        check("author_differs_from_reviewer", False, "author and reviewer are required")
    elif author == reviewer:
        findings.append(_finding("SELF_REVIEW", "BLOCK", "the author cannot review this change", author, True))
        check("author_differs_from_reviewer", False, "author and reviewer are the same")
    else:
        check("author_differs_from_reviewer", True, "author and reviewer differ")

    base = request.get("base_green")
    if not isinstance(base, bool):
        findings.append(_invalid("base_green", "base_green must be true or false"))
        check("base_is_green", False, "base_green is not a boolean")
    elif not base:
        findings.append(_finding("BASE_RED", "BLOCK", "the base is not green", "base_green=false", True))
        check("base_is_green", False, "base is not green")
    else:
        check("base_is_green", True, "base is green")

    files = request.get("files")
    files_valid = isinstance(files, list) and bool(files)
    if not files_valid:
        findings.append(_invalid("files", "files must be a non-empty list"))
        file_findings: list[dict[str, Any]] = []
    else:
        file_findings = _check_receipts(files)
    findings.extend(file_findings)
    receipt_ok = files_valid and not any(finding["block"] for finding in file_findings)
    check(
        "receipts_match",
        receipt_ok,
        "all declared receipts match" if receipt_ok else "a receipt or file entry is invalid",
    )

    declared: set[str] = set()
    if files_valid:
        for item in files:
            if isinstance(item, dict) and item.get("declared") is True and _text(item.get("path")):
                declared.add(str(item["path"]))
    diff_value = request.get("diff", "")
    changed: set[str] = set()
    if isinstance(diff_value, str):
        changed.update(_diff_paths(diff_value))
    listed = request.get("diff_files", [])
    changed_valid = isinstance(listed, list) and all(_text(path) for path in listed)
    if not changed_valid:
        findings.append(_invalid("diff_files", "diff_files must be a list of non-empty strings"))
    else:
        changed.update(str(path) for path in listed)
    missing = sorted(changed - declared)
    check(
        "diff_files_declared",
        changed_valid and not missing,
        "all changed files are declared" if changed_valid and not missing else "a changed file is not declared",
    )
    for path in missing:
        findings.append(
            _finding("UNDECLARED_FILE", "BLOCK", "a changed file has no declared receipt", path, True)
        )

    diff = request.get("diff", "")
    diff_valid = isinstance(diff, str)
    if not diff_valid:
        findings.append(_invalid("diff", "diff must be a string"))
        diff = ""
    hits = request.get("forbidden_hits", [])
    hits_valid = isinstance(hits, list)
    if not hits_valid:
        findings.append(_invalid("forbidden_hits", "forbidden_hits must be a list"))
        hits = []
    allow = request.get("allow", [])
    allow_valid, allow_findings = _validate_allow(allow)
    if not allow_valid:
        findings.extend(allow_findings)
    if not isinstance(allow, list):
        allow = []

    token_findings = _scan_diff(diff, allow) + _explicit_hits(hits, allow)
    placeholders = [finding for finding in token_findings if finding["code"] == "PLACEHOLDER"]
    skipped = [finding for finding in token_findings if finding["code"] == "SKIPPED_TEST"]
    high = [finding for finding in token_findings if finding["code"] == "FORBIDDEN_TOKEN"]
    findings.extend(token_findings)

    scanned = (diff_valid and bool(diff.strip())) or (hits_valid and bool(hits))
    if not scanned:
        findings.append(
            _finding("NO_SCAN", "BLOCK", "a diff or explicit forbidden_hits is required", "diff/forbidden_hits", True)
        )
    check(
        "content_scanned",
        bool(scanned),
        "a diff or explicit hit was scanned" if scanned else "no diff and no explicit hit",
    )
    check(
        "no_placeholder",
        not placeholders,
        "no placeholder token" if not placeholders else f"{len(placeholders)} placeholder token(s)",
    )
    check(
        "no_forbidden_token",
        not high,
        "no forbidden token" if not high else f"{len(high)} forbidden token(s)",
    )

    gates = request.get("gates")
    gates_valid, bad_gates, gate_findings = _validate_gates(gates)
    findings.extend(gate_findings)
    gates_ok = gates_valid and not bad_gates
    check(
        "gates_pass",
        gates_ok,
        "all gates pass" if gates_ok else "a gate failed or the gate list is invalid",
    )
    for gate in bad_gates:
        findings.append(_finding("GATE_FAILED", "BLOCK", f"{gate['name']}: {gate['detail']}", gate["name"], True))

    tests = request.get("tests")
    tests_valid, test_findings = _validate_tests(tests)
    if not tests_valid:
        findings.extend(test_findings)
        check("tests_ok", False, "the tests object is invalid")
        check("no_skipped_test", False, "the tests object is invalid")
    else:
        ran = tests["ran"]
        failed = tests["failed"]
        errors = tests["errors"]
        skipped_count = tests.get("skipped", 0)
        total_skipped = len(skipped) + skipped_count
        if skipped_count:
            findings.append(
                _finding("SKIPPED_TEST", "BLOCK", f"{skipped_count} test(s) skipped", "tests.skipped", True)
            )
        tests_ok = tests["ok"] is True and ran > 0 and failed == 0 and errors == 0
        check(
            "tests_ok",
            tests_ok,
            f"ran {ran}, failed {failed}, errors {errors}, ok {tests['ok']}",
        )
        if not tests_ok:
            findings.append(
                _finding(
                    "TESTS_RED",
                    "HIGH",
                    f"ran {ran}, failed {failed}, errors {errors}, ok {tests['ok']}",
                    "tests",
                )
            )
        check(
            "no_skipped_test",
            total_skipped == 0,
            "no test is skipped" if total_skipped == 0 else f"{total_skipped} skipped test signal(s)",
        )

    blocked = any(finding["block"] for finding in findings)
    final = _finalize(findings)
    verdict = "BLOCK" if blocked else ("CHANGES" if final else "PASS")
    return {"verdict": verdict, "findings": final, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        print(USAGE)
        return 0
    if len(args) > 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        if args:
            data = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        else:
            data = json.load(sys.stdin)
        result = review(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"review_gate: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
