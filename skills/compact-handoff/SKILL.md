---
name: compact-handoff
description: Turn a pile of receipts (test runs, audits, drops, PRs) into a short top-k handoff that points at the raw receipts by path and sha256_12, checks each local receipt's hash first, and stays under the 1,500-token handoff ceiling. Use when handing work to another seat, session or person.
---

# compact-handoff

Capability `compact-handoff` in `horus.contract/v1`. Read only; prints the
handoff. Writing it somewhere is the caller's step.

## Run

```sh
python3 scripts/handoff.py receipts.jsonl --k 5 --root . --title "PR 31 handoff"
python3 scripts/handoff.py receipts.jsonl --json      # adds k, tokens, band
```

One receipt per line:

```json
{"id":"t1","ref":"08_Evidence/2026-12-17_ci/tests.log","sha256":"<64 hex>","severity":"high","status":"fail","summary":"2 of 61 tests fail in skill drift","ts":"2026-12-17T00:10:00Z"}
```

`severity`: blocker, high, medium, low, info. `status`: open, fail, pass, done.
`ref` is a path relative to `--root` or a URL. `sha256_12` may stand in for `sha256`.

## What it does

1. Validates every row (fields, enums, hash shape, unique ids). A bad row refuses.
2. With `--root`, hashes every local ref. A missing file or a mismatch refuses
   with `INTEGRITY`: a summary must not outrun its evidence. URLs are listed, not hashed.
3. Ranks open/failed before closed, then by severity, then newest first.
4. Lists the top k as `severity/status summary (ref, sha256_12)` and names the
   receipts file with its own sha256_12, so the reader can fetch everything else.
5. Counts tokens as chars/4 (OC-05 bands: Green < 1,050, Yellow < 1,350,
   Yellow-Critical <= 1,500). Over 1,500, k shrinks; at k = 1 and still over, refuses.

## Rules

- Point, do not paste. No raw logs, diffs or envelope bodies in the handoff.
- Summaries are one line each and carry no secrets (run `error-triage`
  redaction on failure text first).
- The reader acts on the raw receipt, never on the summary line alone.

## Test

```sh
python3 -m unittest discover -s tests -v
```

10 tests: ranking and pointers, tampered and missing receipts, ref escaping
the root, URL refs, budget shrink, bad rows, duplicate ids, band edges, CLI exit codes.
