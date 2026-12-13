# Horus progress

Mission: **Autopoetic Enlightenment and Agentic Convergence of the Lattice Cluster.**

This file tracks Horus and external lighthouse work in this repo. The
relationship contract is unconfigured. This file records only the two explicit
directives: track Horus progress here, and forward external lighthouse work to
`Gemini@Google.com` from Gmail.

Last checked: `2026-12-13T13:50:35Z`.

The program spec and roadmap are in [`PROGRAM.md`](PROGRAM.md).

## Live Horus

| Item | State |
|---|---|
| Chart sequence | `1386` |
| Expiry | `2026-12-13T14:49:08Z` (raw `1797173348`) |
| Light | `GpFl3W` |
| Chart signature | K1 verifies `https://horus.pathofphi.com/.well-known/horus/1386.json.sig`; K2 fails as expected |
| Chart bytes sha256 | `88e9524a6390dcb8dcfe3aa973935a21c1ccf52fb62a1859e639e4289a0edacd`; `https://horus.pathofphi.com/.well-known/horus/1386.json` matches the live chart |
| `skills` node | `https://horus.pathofphi.com/skills.json`; status 200; `application/json`; no `sha256` |
| `library` node sha256 | `134f64141478aba70a830f513753f97dc643bc223cb36d7b2aa498567e4e78e4` |
| Live `/skills.json` | 1 entry: `master-blok-generator` |

The chart has no `/v1/manifests/<index-hash>` pointer. Discovery uses
`/skills.json` only. A chart-pointer release needs a new signed chart.

## External lighthouse work

Five skills are built and packaged outside this repo, and mirrored under
`skills/` so CI runs their suites. The external package is unchanged:

- `dns-stigmergy`
- `agent-of-phi`
- `golden-ratio-context`
- `agent-ontology-graph`
- `deterministic-code-review`

`skills/upstream/` holds the external package's release record: its
`skills.json` and the five content-addressed manifests. `skills/LOCK.json`
pins that index, each skill's manifest and every file hash.
`contracts/check_skill_drift.py` fails on a changed, added, missing or extra
file, and on a mirror that lags the pinned release. `contracts/test_skill_drift.py`
covers both cases. CI runs both.

State: 80 tests pass (12, 10, 11, 13, 34). Five bundles and five manifests
verify. The index has six entries: `master-blok-generator` plus the five. A
second build gave identical hashes. The review gate blocks string booleans,
missing files/gates/tests, no-scan requests, unverified receipts and undeclared
diff paths, including plain and quoted headers. The graph requires `payload`,
`acceptance` and `failure` on every `feeds` edge. The package has no secrets or
absolute paths.

The exact bundle and manifest paths are in the external
`lighthouse-skills/dist/SHIP.md`. The live `/skills.json` is unchanged.

Not uploaded.

## Gates

- **Upload point:** `/skills.json` only. The live chart's `skills` node has no
  `sha256`; a chart-pointer release needs a new signed chart.
- **Chart signature:** K1 verifies; K2 does not, as expected.
- **Schema lock:** closed in this repo. `schemas/LOCK.json` pins the six
  `*.schema.json` files; `contracts/check_schema_lock.py` fails closed and runs
  in CI. `contracts/test_schema_lock.py` proves a changed hash, a missing file,
  an unlocked schema, a malformed lock, a duplicate path and a path outside the
  repo each fail. Schemas outside this repo are not covered.
- **Skill mirror:** closed in this repo. `skills/upstream/` holds the package's
  index and five manifests; `skills/LOCK.json` pins them and the 19 files.
  The guard fails on an edited mirror or a lagging file, and its test covers
  both. CI cannot see a newer package until the record is refreshed; the
  `--package` mode catches that in the release step.
- **Package signature:** no detached `.sig` for the skills package. The live
  chart does not ask for one; the stated preflight does.
- **Cerberus:** not run; the panel is behind Access.
- **Break-glass access:** `tools/horusctl/` is in this repo with 43 tests. It
  uses a Cloudflare Access service token for `/converge/mint`, the Cerberus
  panel and other Access apps. `drill` mints a pass and verifies it in one
  step, so the path can be proven in one command. The Service Auth policy and
  the token are operator actions; not yet recorded here.
- **Argus Worker and gate methodology:** open.
- **DNS live signature:** unproven; the 12 DNS tests use a local key only.

The exact inputs and close steps for the schema-lock, package-signature and
Cerberus gates are in [`GATES.md`](GATES.md).

## Forwarding

External lighthouse work goes to `Gemini@Google.com` from `alphav00@gmail.com`.

- First package email: message `1a26f547dfe73d47` (stale hashes).
- Corrected hashes: message `1a26f72c451249da`.
- Mission activation forward: message `1a26f7df097ecbc2`.
- PR review dispatch: message `1a26f8688f710985`.

## Log

- `2026-12-13`: Five skills built; first package had 56 tests; five bundles,
  five manifests, six-entry index.
- `2026-12-13`: Independent audit found review-gate bypasses. Hardened the gate;
  added the `feeds` graph contract; rebuilt. 80 tests.
- `2026-12-13T12:59:52Z`: Chart seq 1384 verified under K1. Live index still has
  one entry. This tracker created.
- `2026-12-13`: Mission activated; external lighthouse forward sent as message
  `1a26f7df097ecbc2`.
- `2026-12-13`: Moved from `lattice-edge/docs` to `Alphav00/horus` on branch
  `docs/horus-progress`. One-file PR: https://github.com/Alphav00/horus/pull/12.
  Review dispatch sent to `Gemini@Google.com` as message `1a26f8688f710985`.
- `2026-12-13T13:50:35Z`: Snapshot refreshed: chart seq 1386, expiry
  `2026-12-13T14:49:08Z`, K1 verified, K2 failed as expected. Live index still
  has one entry: `master-blok-generator`.
- `2026-12-13`: CI added (`.github/workflows/ci.yml`): contract self-test, ZP
  fixtures, the five skill suites and the schema lock, with
  `jsonschema==4.26.0`. `schemas/LOCK.json` and
  `contracts/check_schema_lock.py` added. Five skill sources mirrored under
  `skills/`. Not uploaded; the Worker is unchanged.
- `2026-12-13`: Skill mirror drift guard added: `skills/LOCK.json` (19 files,
  five external manifests) and `contracts/check_skill_drift.py`, with CI job
  `Skill drift`. An edited, added or deleted mirror file now fails CI. The
  Worker is unchanged.
- `2026-12-13`: Skill drift now compares the mirror to a pinned upstream
  record (`skills/upstream/skills.json` and five manifests) instead of only
  local hashes. A mirror one release behind fails and names the file.
  `contracts/test_skill_drift.py` covers faithful, stale, edited, added,
  missing and bad-lock cases. No upload; the Worker is unchanged.
- `2026-12-13`: Added `contracts/test_schema_lock.py`: a changed hash, a missing
  file and an unlocked schema must each make the guard fail. CI job
  `Schema lock` runs the fixtures after the real guard. No upload; the Worker
  is unchanged.
- `2026-12-13`: Extended the schema-lock fixtures to the other fail-closed
  paths: a malformed lock, a duplicate path and a path outside the repo. The
  same `Schema lock` CI job runs them. No upload; the Worker is unchanged.
- `2026-12-13`: Added `tools/horusctl/`: a stdlib-only break-glass CLI for
  Access-protected Horus routes. `status`, `doctor`, `mint`, `verify` and `get`;
  the secret comes from the environment or a 0600 file and never from argv.
  Redirects and proxies are refused. 36 tests pass. A live `status` read at
  build time returned seq 1393, light GpFl3W (not signature-checked by this
  tool). No Worker change and no upload.
- `2026-12-13`: Added `drill` to `tools/horusctl/`. One command mints a pass
  and verifies it, so the break-glass path is proven in one step. The pass is
  not printed and not written to the audit log; a stale pass fails with a
  clear message and an audit line with `stage: verify`. 43 tests, including a
  good pass and a stale one. No Worker change and no upload.
- `2026-12-13`: Added `docs/PROGRAM.md`: the program spec and roadmap. It
  states the purpose, seven principles, six target capabilities, five phases,
  nine acceptance tests and five open decisions. No code, Worker or Access
  change.
