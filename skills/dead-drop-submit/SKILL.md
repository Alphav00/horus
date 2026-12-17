---
name: dead-drop-submit
description: Write a signed queenb.drop.v1 dead-drop envelope: JCS SHA-256 of the payload, Ed25519 seat signature over the domain-separated preimage, schema and ZP hygiene checks, idempotent write to an outbox. Use when an agent must leave a note for the staging queue or another seat.
---

# dead-drop-submit

Capability `dead-drop-submit` in `horus.contract/v1`. Side effect: one local
file write. Posting the file anywhere (Worker, Discord drop) is a separate step
that needs Chi's go.

## Run

```sh
export DROP_SIGNING_KEY_FILE=/path/to/seat-ed25519.pem   # per-seat key, never k1/k2
python3 scripts/submit.py build --payload note.json --seq 1382 --light GpFl3W \
  --agent-id THOR-SPK-001 --role Builder --model-seat "Claude Opus" \
  --key-id thor-spark-01 --queue STAGING_spark_audit_hbb.md [--linear-ref HOL-348]
python3 scripts/submit.py verify outbox/<drop_id>.json --public-key <b64u>
```

`note.json` is the `draft_payload`: `classification`, `title`,
`delta_markdown`, `evidence_receipts`, `pruning_hint`. Take `--seq` and
`--light` from a `beacon-verify` result of `PROCEED`; never type them from memory.

## What build does

1. Refuses key ids `k1`/`k2` (chart keys never sign drops).
2. Runs the shared ZP-01..06 gate (`contracts/zp.py`) on title, body and
   receipts, and a credential pattern scan. Any hit refuses.
3. `payload_sha256` = SHA-256 of RFC 8785 JCS `draft_payload`; `drop_id` = its first 12 hex.
4. Signs `queenb.drop.v1|sha|seq|light|iat|agent_id|role|sector|queue|ttl`.
5. Validates against `contracts/queenb-drop.v1.schema.json` (Draft 2020-12,
   `jsonschema` required) and re-verifies its own signature.
6. Writes `outbox/<drop_id>.json` atomically. Same id and bytes: `unchanged`.
   Same id, other bytes: refused, never overwritten.

Prints one JSON line: `status` `WRITTEN` with `drop_id`, `path`, `bytes`,
`file_sha256_12`, `public_key`; or `REFUSED` with `reason`. Exit 0 ok, 1
refused, 2 config (missing key, no `cryptography`).

## Rules

- The private key stays in the file named by the environment. It is never
  printed, logged or put in the envelope.
- A check that cannot run (no `jsonschema`, no ZP gate) refuses the drop.
- Unsigned drops (`sig_alg: none`) are valid under the schema but this skill
  does not write them.
- Hand the receipt to `compact-handoff`, not the envelope body.

## Test

```sh
python3 -m unittest discover -s tests -v
```

13 offline tests: build and verify, idempotent rewrite, conflicting rewrite,
k1/k2 refused, ZP-06 entity, ZP-01 placeholder, credential, schema violation,
tampered payload, wrong key, key never printed, missing key, JCS shape.

## Not verified

The Worker's drop route and the per-seat key registry are not live; the key
id format follows the schema only.
