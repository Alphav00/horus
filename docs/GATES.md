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
hash or an unlocked schema. `contracts/test_schema_lock.py` proves those
failures and the other fail-closed paths: a malformed lock, a duplicate path
and a path outside the repo. CI runs the guard and the fixtures on every push
and pull request to `main`.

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
- Tests: `contracts/test_schema_lock.py`.

### Steps

1. Scope: done. Every `*.schema.json` in this repo is locked, wherever it sits.
2. `schemas/LOCK.json`: done. One `path` and `sha256` pair per file; the hash
   is over the file bytes.
3. Guard: done. It fails on a missing path, a changed hash, a schema with no
   lock entry, a malformed lock, a duplicate path or a path that leaves the repo.
4. CI: done. Job `schema-lock` in `.github/workflows/ci.yml` runs the guard
   and the fixtures.
5. Open: record the guard output in the release record.
6. The existing checks also run in CI:
   - `python3 contracts/check.py --self-test` (needs `jsonschema==4.26.0`)
   - `python3 -m unittest contracts/test_zp.py`
   - in `lattice-edge`: `python3 scripts/verify_zp_gate.py`

### Done when

The guard and its fixtures pass on `main`; a changed hash, a missing file, an
unlocked schema, a malformed lock, a duplicate path and a path outside the repo
each fail.

Owner: release owner.

## Skill mirror

### Current state

The five mirrored skills are checked against a pinned copy of the external
package's release record, not against hashes of the mirror itself:

- `skills/upstream/skills.json` is a byte copy of the package `dist/skills.json`.
- `skills/upstream/manifests/<sha256>` are byte copies of the five package
  manifests: `dns-stigmergy`, `agent-of-phi`, `golden-ratio-context`,
  `agent-ontology-graph` and `deterministic-code-review`.
- `skills/LOCK.json` records the index sha256, each skill's manifest sha256 and
  each file's byte count and sha256.

`contracts/check_skill_drift.py` verifies the index and manifest bytes, the
manifest file lists and the 19 mirrored files. An edited, added, missing or
extra file fails. A mirror that lags the pinned release also fails, with the
skill and file named. `contracts/test_skill_drift.py` proves the faithful and
stale cases, plus edited, added, missing and bad-lock cases. CI runs both.

The pinned record is a snapshot. CI cannot see a newer package until the record
is refreshed, and the refresh needs the package tree.

### Inputs

- External package: `lighthouse-skills/` next to this repo, or a checkout of it.
- External index: `dist/skills.json`.
- External manifests: `dist/manifests/<sha256>`.
- Pinned record: `skills/upstream/`.
- Lock: `skills/LOCK.json`.
- Guard: `contracts/check_skill_drift.py`.
- Tests: `contracts/test_skill_drift.py`.

### Steps

1. Rebuild the external package and run its tests.
2. Where the package is checked out, run
   `python3 contracts/check_skill_drift.py --package ../lighthouse-skills`.
   It fails when the package, its manifests and the pinned record disagree.
3. Refresh the record and the lock:
   `python3 contracts/check_skill_drift.py --package ../lighthouse-skills --write`.
   Review the diff. It names every changed file and manifest.
4. Copy the five skill folders into `skills/`, then run
   `python3 contracts/check_skill_drift.py` and
   `python3 -m unittest contracts/test_skill_drift.py -v`. Both must pass.
5. CI: done. Job `skill-drift` runs the guard and the test.
6. Open: run the `--package` check in the release step, so a new build cannot
   sit unrefreshed.

### Done when

The guard and test pass on `main`; an upstream advance, an edited file, an
added file and a missing file each fail, and the stale case names the skill and
file.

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
  With a service token, `python3 tools/horusctl/horusctl.py get
  https://mcp.pathofphi.com/cerberus --out cerberus.html` saves the panel to a
  0600 file. See `tools/horusctl/README.md`.
- A path check before the run: `python3 tools/horusctl/horusctl.py drill
  <guest> --token-file ~/.config/horusctl/access.env`. It mints a pass and
  verifies it. `drill ok` means Access, the Worker and the pass all work.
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
   `*.cloudflareaccess.com`; that is out of range. `horusctl get` refuses the
   redirect and exits 2 when the token is not accepted.
2. Select the review target or policy.
3. Submit the package and audit evidence in Judge.
4. Record the verdict and the reviewer identity.
5. Attach the verdict to the release record.

### Done when

The verdict record is attached to the release record, with the reviewer named.

Owner: Chi / release owner. No upload.
