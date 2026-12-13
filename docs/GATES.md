# Horus gate runbooks

The exact inputs and steps for the four gates: schema lock, skill mirror,
package signature and Cerberus. These steps were in the PR #12 body. They now
live in the repo.

- Live state: [`HORUS_PROGRESS.md`](HORUS_PROGRESS.md)
- Package: five skill bundles and manifests, listed in the external
  `lighthouse-skills/dist/SHIP.md`
- Checked: `2026-12-13`

This file does not upload a bundle and does not change the Worker. Steps that
touch production are separate releases. Do not merge or deploy without the
release owner's go.

| Gate | State |
|---|---|
| Schema lock | Closed in this repo: `schemas/LOCK.json` and `contracts/check_schema_lock.py` run in CI |
| Skill mirror | Closed in this repo: `skills/LOCK.json` and `contracts/check_skill_drift.py` run in CI |
| Package signature | Open: no detached `.sig` for the package |
| Cerberus | Open: not run; panel behind Cloudflare Access |

## Schema lock

### Current state

`schemas/LOCK.json` pins all six `*.schema.json` files in `Alphav00/horus`:
the three contracts and the three skill schemas, now mirrored under `skills/`.
`contracts/check_schema_lock.py` fails closed on a missing file, a changed byte
hash or an unlocked schema. CI runs it on every push and pull request to
`main`.

`contracts/check.py` also pins the Silas contract schema by canonical sha256:
`e19d763fc33b1c14312dacd2af69f4b39f20e88f80ab886330120c83f67a1900`.

Schemas outside this repo, such as `lattice-edge` and the app's Room schemas,
are out of scope.

### Inputs

- Scope: every `*.schema.json` in this repo.
- Byte sha256 values today:
  - `agent-of-phi/assets/assignment.schema.json`:
    `74b977abdb0bbfbad0a075a5159a003339f2baf17e3f336d059985a3f3bb728f`
  - `agent-ontology-graph/assets/graph.schema.json`:
    `b63339486f3ca6c25e6bba9fdf2cc579455578fa92b202883f3330d15a4f3c6c`
  - `deterministic-code-review/assets/review.schema.json`:
    `dd22cdf18c949737229853ebb93d5f285ba09a637afbf9e7fd97a35704f5613b`
- Lock path: `schemas/LOCK.json`.
- Guard: `contracts/check_schema_lock.py`.

### Steps

1. Scope: done. Every `*.schema.json` in this repo is locked, wherever it sits.
2. `schemas/LOCK.json`: done. One `path` and `sha256` pair per file; the hash
   is over the file bytes.
3. Guard: done. It fails on a missing path, a changed hash or a schema with no
   lock entry.
4. CI: done. Job `schema-lock` in `.github/workflows/ci.yml` runs the guard.
5. Open: record the guard output in the release record.
6. The existing checks also run in CI:
   - `python3 contracts/check.py --self-test` (needs `jsonschema==4.26.0`)
   - `python3 -m unittest contracts/test_zp.py`
   - in `lattice-edge`: `python3 scripts/verify_zp_gate.py`

### Done when

The guard passes on `main`, and a changed schema makes it fail.

Owner: release owner.

## Skill mirror

### Current state

`skills/LOCK.json` pins all 19 files of the five mirrored lighthouse skills:
`dns-stigmergy`, `agent-of-phi`, `golden-ratio-context`,
`agent-ontology-graph` and `deterministic-code-review`. For each file it records
the byte count and byte sha256. For each skill it records the sha256 of the
external `dist/manifests/<sha>` file that lists those bytes.
`contracts/check_skill_drift.py` fails closed on a missing folder, a missing
file, an extra file, a changed byte hash, an unknown skill or a malformed lock.
CI runs it on every push and pull request to `main`.

CI cannot see a newer external package: the package is not in this repo. The
check proves the mirror matches the external record, not that the record is
current.

### Inputs

- External package: `lighthouse-skills/` next to this repo, or a checkout of it.
- External index: `dist/skills.json`.
- External manifests: `dist/manifests/<sha256>`.
- Lock path: `skills/LOCK.json`.
- Guard: `contracts/check_skill_drift.py`.

### Steps

1. Rebuild the external package and run its tests.
2. Where the package is checked out, run
   `python3 contracts/check_skill_drift.py --package ../lighthouse-skills`.
   It fails when the package, its manifests and the lock disagree.
3. Refresh the lock from the package:
   `python3 contracts/check_skill_drift.py --package ../lighthouse-skills --write`.
   Review the diff: it names every changed file.
4. Copy the five skill folders into `skills/`, then run
   `python3 contracts/check_skill_drift.py --package ../lighthouse-skills`. It
   must pass.
5. CI: done. Job `skill-drift` in `.github/workflows/ci.yml` runs the guard.

### Done when

The guard passes on `main`, and an edited, added or deleted mirror file makes
it fail.

Owner: release owner. No upload.

## Package signature

### Current state

The chart `.sig` verifies under K1. K2 does not, as expected. The skills
package has no detached `.sig`. The live chart's `skills` node is a relay to
`https://horus.pathofphi.com/skills.json` with `expect.status` 200 and
`expect.content_type` `application/json`. It has no `sha256` and no `sig`
field (checked `2026-12-13`).

The chart signature is not a package signature.

### Inputs

- Exact canonical bytes to sign: `dist/skills.json`, or a manifest index.
  Freeze the sha256.
- Private key slot on bld-golden: `HORUS_ED25519_K1_PEM_B64` or
  `HORUS_ED25519_K2_PEM_B64`, read from `stack.env.sops`. Never print it.
- Public keys: `/opt/bld-golden/horus/K1.pub` and `K2.pub`.
- Output `.sig` path: next to the index, or a stable
  `/v1/manifests/<sha>.sig` path.
- A verifier and a discovery field.

### Steps

1. Freeze the canonical bytes. Publish their sha256.
2. On bld-golden, sign those bytes with Ed25519 K1 or K2. Use the same
   base64url 86-character format as the chart `.sig`; `signer/horus_signer.py`
   shows the pattern.
3. Publish the `.sig` at the stable path.
4. Add `sha256` and `sig` to the chart's `skills` node, or add a client-side
   verifier. The current chart has neither.
5. Update the app to fetch and verify before it stores a bundle.
6. Record the public key and the signature in the release record.

### Done when

A client fetches the index and the `.sig`, verifies with the public key, and
refuses a bad signature.

Owner: release owner + signer. Steps 3-5 need a new signed chart and a Worker
release.

## Cerberus

### Current state

The panel is `https://mcp.pathofphi.com/cerberus`. The chart excludes it and
lists it as a shoal. Unauthenticated, it answers 302 to Cloudflare Access. The
panel has Inject, Watch and Judge views.

Not run. No verdict record.

### Inputs

- A Cloudflare Access session or a service token allowed by the Cerberus policy.
- The target policy or agent name.
- The review payload:
  - five skill names
  - five bundle sha256 values
  - five manifest sha256 values
  - the 80-test result
  - the audit report
  - `SHIP.md`
- The expected verdict record.

### Steps

1. Open the panel through Access. Do not follow a 302 to
   `*.cloudflareaccess.com`; that is out of range.
2. Select the review target or policy.
3. Submit the package and audit evidence in Judge.
4. Record the verdict and the reviewer identity.
5. Attach the verdict to the release record.

### Done when

The verdict record is attached to the release record, with the reviewer named.

Owner: Chi / release owner. No upload.
