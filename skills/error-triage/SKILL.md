---
name: error-triage
description: Look up and classify a failed tool call (HTTP status, git, MCP, schema, signature, beacon failure word) into one class with a retry rule, a redacted excerpt and a fingerprint, and escalate on the third identical failure. Use whenever a tool, command or connector call fails, before retrying it.
---

# error-triage

Capability `error-triage` in `horus.contract/v1`. Read only, except the
optional history file it appends to.

## Run

```sh
python3 scripts/triage.py "HTTP 429 Too Many Requests" --history .triage.jsonl
some-command 2>&1 | python3 scripts/triage.py - --attempt 2
```

One JSON line: `class`, `rule`, `decision` (`RETRY`, `STOP`, `ESCALATE`),
`retry`, `action`, `fingerprint`, `attempt`, `excerpt`. Exit 0 only for `RETRY`.

## Classes

The catalog is `references/catalog.json`. Rules are tried in order; the first
match wins, so integrity and policy beat transport codes (a 403 from a network
policy is `POLICY`, not `PERMISSION`).

| Class | Retry | What to do |
|---|---|---|
| INTEGRITY | never | Hash, signature, lock or schema-parity mismatch. Report; never work around |
| BEACON | never | `HEAVE_TO` / `ABORT_STALE`: obey it |
| POLICY | never | A gate, hook, prompt or network rule refused. Ask Chi |
| AUTH | never | Missing or expired credentials. Ask Chi to reconnect |
| PERMISSION | never | Authenticated, not allowed |
| CONFLICT | once after fix | Re-read state, merge, retry once |
| INPUT | once after fix | Fix the argument or shape, retry once |
| NOT_FOUND | once after fix | Check the name against a listing, retry once |
| RESOURCE | once after fix | Free disk, memory or quota |
| RATE_LIMIT | backoff | Honour Retry-After, max 3 tries |
| TRANSIENT | backoff | 2, 4, 8 s, max 3 tries |
| UNKNOWN | never | Stop and report |

## Rules

- No third identical retry. The fingerprint drops numbers, hex, timestamps and
  quoted values, so "the same failure" is caught across tries. With
  `--history`, the count survives between calls.
- A once-after-fix class escalates on its second identical failure.
- The excerpt is redacted (keys, bearer tokens, `token=`, emails, URL queries)
  and cut to 160 chars. Never paste the raw error into a handoff.
- Add a rule to the catalog when a new failure recurs; keep its pattern narrow
  and put it above any broader rule it overlaps.

## Test

```sh
python3 -m unittest discover -s tests -v
```

8 tests: 14 catalog cases, third-identical escalation, fix-once escalation,
fingerprint stability, redaction, history counting, usage errors, catalog
coverage.
