#!/usr/bin/env python3
"""Compact a pile of receipts into a top-k handoff that points at the raw files.

    handoff.py RECEIPTS.jsonl [--k 5] [--root DIR] [--title T] [--json]

Each line of RECEIPTS.jsonl is one receipt:
  {"id": "r1", "ref": "path/or/url", "sha256": "<64 hex>" | "sha256_12": "<12 hex>",
   "severity": "blocker|high|medium|low|info", "status": "open|fail|pass|done",
   "summary": "<= 200 chars", "ts": "2026-12-17T00:00:00Z"}

Ranking: open or failed before closed, then severity, then newest. The top k
are listed with their ref and sha256_12; the rest are counted and left in the
receipts file, which the handoff names with its own sha256_12.

With --root, every ref that is a relative path under DIR is hashed and must
match its receipt. A mismatch or a missing file refuses the handoff
(INTEGRITY): a summary must not outrun its evidence.

Budget (tokens ~ chars/4, OC-05): Green < 1050, Yellow-Early < 1350,
Yellow-Critical <= 1500, Red > 1500. If the text is Red, k shrinks until it
fits; if k=1 is still Red, the handoff is refused.

Exit: 0 written (Green or Yellow), 1 refused, 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

SEVERITY = {"blocker": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS = {"open": 0, "fail": 0, "pass": 1, "done": 1}
HEX64, HEX12 = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{12}$")
BANDS = ((1050, "GREEN"), (1350, "YELLOW_EARLY"), (1501, "YELLOW_CRITICAL"))


class Refused(Exception):
    pass


def tokens(text: str) -> int:
    return -(-len(text) // 4)


def band(n: int) -> str:
    return next((name for limit, name in BANDS if n < limit), "RED")


def load(path: Path) -> list[dict]:
    out, seen = [], set()
    for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError as exc:
            raise Refused(f"line {no}: not JSON") from exc
        sha = r.get("sha256") or ""
        r["sha256_12"] = sha[:12] if HEX64.match(sha) else r.get("sha256_12", "")
        problems = [k for k in ("id", "ref", "summary") if not isinstance(r.get(k), str) or not r[k].strip()]
        if r.get("severity") not in SEVERITY:
            problems.append("severity")
        if r.get("status") not in STATUS:
            problems.append("status")
        if not HEX12.match(r["sha256_12"]):
            problems.append("sha256")
        if problems:
            raise Refused(f"line {no}: bad {', '.join(problems)}")
        if r["id"] in seen:
            raise Refused(f"line {no}: duplicate id {r['id']}")
        seen.add(r["id"])
        r["summary"] = " ".join(r["summary"].split())[:200]
        out.append(r)
    if not out:
        raise Refused("no receipts")
    return out


def check_refs(receipts: list[dict], root: Path) -> int:
    checked = 0
    for r in receipts:
        if re.match(r"^[a-z][a-z0-9+.-]*://", r["ref"]):
            continue
        pure = PurePosixPath(r["ref"])
        if pure.is_absolute() or ".." in pure.parts:
            raise Refused(f"{r['id']}: ref leaves the root")
        f = root.joinpath(*pure.parts)
        if not f.is_file():
            raise Refused(f"{r['id']}: INTEGRITY ref missing")
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        want = r.get("sha256") or r["sha256_12"]
        if not digest.startswith(want):
            raise Refused(f"{r['id']}: INTEGRITY sha256 mismatch")
        checked += 1
    return checked


def rank(receipts: list[dict]) -> list[dict]:
    newest_first = sorted(receipts, key=lambda r: r.get("ts", ""), reverse=True)
    return sorted(newest_first, key=lambda r: (STATUS[r["status"]], SEVERITY[r["severity"]]))


def render(title: str, ranked: list[dict], k: int, index_ref: str, index_sha12: str) -> str:
    open_n = sum(STATUS[r["status"]] == 0 for r in ranked)
    lines = [f"## {title}", "",
             f"{len(ranked)} receipts, {open_n} open. Top {min(k, len(ranked))} below; raw receipts: "
             f"`{index_ref}` (sha256_12 `{index_sha12}`).", ""]
    for r in ranked[:k]:
        lines.append(f"- **{r['severity']}/{r['status']}** {r['summary']} (`{r['ref']}`, `{r['sha256_12']}`)")
    rest = len(ranked) - k
    if rest > 0:
        lines += ["", f"{rest} more in the receipts file. Read the raw receipt before acting on any line."]
    return "\n".join(lines) + "\n"


def build(path: Path, k: int, root: Path | None, title: str) -> dict:
    receipts = load(path)
    checked = check_refs(receipts, root) if root else 0
    raw = path.read_bytes()
    ranked = rank(receipts)
    for kk in range(max(1, k), 0, -1):
        text = render(title, ranked, kk, path.name, hashlib.sha256(raw).hexdigest()[:12])
        n = tokens(text)
        if band(n) != "RED":
            return {"status": "OK", "k": min(kk, len(ranked)), "tokens": n, "band": band(n),
                    "refs_checked": checked, "receipts": len(ranked), "markdown": text}
    raise Refused("RED: over 1,500 tokens even at k=1; shorten the summaries")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Top-k handoff pointing at raw receipts")
    ap.add_argument("receipts", type=Path)
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--root", type=Path)
    ap.add_argument("--title", default="Handoff")
    ap.add_argument("--json", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.k < 1 or not args.receipts.is_file():
        print("need --k >= 1 and an existing receipts file", file=sys.stderr)
        return 2
    try:
        out = build(args.receipts, args.k, args.root, args.title)
    except Refused as exc:
        print(json.dumps({"status": "REFUSED", "reason": str(exc)}, sort_keys=True))
        return 1
    if args.json:
        print(json.dumps(out, sort_keys=True))
    else:
        print(out["markdown"], end="")
        print(f"{out['band']} {out['tokens']} tokens, k={out['k']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
