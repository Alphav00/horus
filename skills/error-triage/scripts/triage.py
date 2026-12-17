#!/usr/bin/env python3
"""Look up and classify a tool failure, and stop repeat retries.

    triage.py "<error text>" [--attempt N] [--history FILE]
    some-command 2>&1 | triage.py - [--attempt N] [--history FILE]

The first catalog rule whose pattern matches sets the class (rule order is
severity order: integrity and policy before transport). No match is UNKNOWN,
which is a stop.

The fingerprint is sha256_12 of the text with numbers, hex runs, timestamps
and quoted values removed, so the same failure on a later try has the same
fingerprint. With --history, each call appends {fingerprint, class} to a
JSONL file and counts earlier entries with the same fingerprint. A third
identical attempt (--attempt 3, or two earlier history hits) is ESCALATE
whatever the class: no third identical retry.

Prints one JSON object. The echoed excerpt is redacted and at most 160 chars.
Exit: 0 retry allowed, 1 stop or escalate, 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "references" / "catalog.json"
REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*KEY-----.*?(?:-----END [A-Z ]*KEY-----|$)", re.S), "[key]"),
    (re.compile(r"(?i)\bbearer\s+[^\s\"',;]+"), "Bearer [redacted]"),
    (re.compile(r"(?i)\b(token|authorization|api[_-]?key|secret|password)\b[\"']?\s*[:=]\s*[\"']?(?:bearer\s+)?[^\s\"',;]+"), r"\1=[redacted]"),
    (re.compile(r"\b(?:gh[pousr]|xox[abp]|sk)[-_][A-Za-z0-9_-]{16,}"), "[token]"),
    (re.compile(r"https?://[^\s\"'<>]+"), lambda m: m.group(0).split("?", 1)[0] + ("?[q]" if "?" in m.group(0) else "")),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[email]"),
]
NORMALIZE = [
    (re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+Z?"), "<ts>"),
    (re.compile(r"\b[0-9a-f]{7,}\b", re.I), "<hex>"),
    (re.compile(r"\d+"), "<n>"),
    (re.compile(r"\"[^\"]*\"|'[^']*'"), "<q>"),
    (re.compile(r"\s+"), " "),
]


def load_catalog(path: Path = CATALOG) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    for rule in doc["rules"]:
        if rule["class"] not in doc["classes"]:
            raise ValueError(f"rule {rule['id']} names unknown class {rule['class']}")
        rule["_re"] = [re.compile(p, re.I) for p in rule["patterns"]]
    return doc


def redact(text: str) -> str:
    for pattern, repl in REDACT:
        text = pattern.sub(repl, text)
    return text


def fingerprint(text: str) -> str:
    norm = redact(text)
    for pattern, repl in NORMALIZE:
        norm = pattern.sub(repl, norm)
    return hashlib.sha256(norm.strip().lower().encode("utf-8")).hexdigest()[:12]


def classify(text: str, catalog: dict, attempt: int = 1, prior_hits: int = 0) -> dict:
    rule = next((r for r in catalog["rules"] if any(p.search(text) for p in r["_re"])), None)
    cls = rule["class"] if rule else "UNKNOWN"
    info = catalog["classes"][cls]
    fp = fingerprint(text)
    identical = max(attempt, prior_hits + 1)
    out = {"class": cls, "rule": rule["id"] if rule else None, "retry": info["retry"],
           "action": info["action"], "fingerprint": fp, "attempt": identical,
           "excerpt": redact(text.strip())[:160], "decision": "RETRY" if info["retry"] != "never" else "STOP"}
    if out["decision"] == "RETRY" and identical >= 3:
        out.update(decision="ESCALATE", action="ESCALATE: third identical failure. Stop retrying; report fingerprint, class and excerpt to Chi.")
    elif out["decision"] == "RETRY" and info["retry"] == "once_after_fix" and identical >= 2:
        out.update(decision="ESCALATE", action="ESCALATE: the fix did not clear it. Report instead of retrying.")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Classify a tool failure")
    ap.add_argument("text", help="error text, or - for stdin")
    ap.add_argument("--attempt", type=int, default=1)
    ap.add_argument("--history", type=Path)
    ap.add_argument("--catalog", type=Path, default=CATALOG)
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    text = sys.stdin.read(65536) if args.text == "-" else args.text
    if not text.strip() or args.attempt < 1:
        print("empty error text or bad --attempt", file=sys.stderr)
        return 2
    catalog = load_catalog(args.catalog)
    prior = 0
    fp = fingerprint(text)
    if args.history and args.history.exists():
        for line in args.history.read_text(encoding="utf-8").splitlines():
            try:
                prior += json.loads(line).get("fingerprint") == fp
            except ValueError:
                continue
    out = classify(text, catalog, args.attempt, prior)
    if args.history:
        with args.history.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"fingerprint": fp, "class": out["class"]}, sort_keys=True) + "\n")
    print(json.dumps(out, sort_keys=True))
    return 0 if out["decision"] == "RETRY" else 1


if __name__ == "__main__":
    sys.exit(main())
