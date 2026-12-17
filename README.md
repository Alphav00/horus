# Horus Lattice Beacon — source mirror

Private mirror. No keys, tokens or secrets (scanned before push). Deploys still run from bld-golden and each needs Chi's "go".

**Primary library doc: [contracts/CONTRACT.md](contracts/CONTRACT.md)** (Beacon Contract, `horus.contract/v1`). bloK under `/blok/` is now a legacy dialect.

| Path | What it is | Source |
|---|---|---|
| contracts/horus.contract.v1.json, contracts/CONTRACT.md | Beacon Contract: invariants, routing and capabilities, dialect-neutral; schema `contracts/horus-contract.v1.schema.json`, checker `check_horus_contract.py`. Proposed, not served by the Worker yet | written here, 2026-12-17 |
| skills/beacon-verify, skills/dead-drop-submit, skills/error-triage, skills/compact-handoff | The contract's four capabilities, each with a script and offline tests (16, 13, 8, 10). Not bundled or served yet | written here, 2026-12-17 |
| live/worker.bundle.js | **Exactly what is deployed** as Worker `horus` (sha256 prefix 123198d951627da8, matched against Cloudflare 2026-11-29) | /opt/bld-golden/horus-src/lh015/worker.lighthouse-015.js |
| worker/src/*, worker/wrangler.jsonc | Last unbundled source on disk (2026-11-24). **Stale**: lacks /v1 upload point and /skills | /opt/bld-golden/horus/worker/ |
| signer/* | bld-golden signer, swarm scripts, chart templates | /opt/bld-golden/horus/signer/ |
| tools/horusctl/ | Break-glass CLI for Access-protected Horus routes: `status`, `doctor`, `mint`, `verify`, `drill`, `get`; 43 tests | written here, 2026-12-13 |
| docs/PROGRAM.md | Program spec and roadmap: purpose, principles, capabilities, phases, acceptance tests, open decisions | written here, 2026-12-13 |
| signer/swarm_read.py | _swarm reader check (spec v0.7 §0–0.2): returns LIVE/STANDBY/STALE/DARK/UNVERIFIED and REJECT_UNVERIFIED → ABORT_STALE → HEAVE_TO. Read-only. Tests: `cd signer && python3 -m unittest test_swarm_read` | written here, 2026-12-09 (SW-1) |
| contracts/zp-rules.json, contracts/zp.py, worker/src/zp.js | Shared zero-placeholder gate ZP-01..06 for Worker, signer and checker; see contracts/README.md. Not deployed yet | written here, 2026-12-09 |
| contracts/* | SilasVanceAnswerSet JSON Schema (strict), examples and `check.py`; see contracts/README.md. Not served by the Worker yet | written here, 2026-11-30 |
| contracts/skill-manifest.schema.json, contracts/check_skill_manifest.py | HorusSkillManifest contract (strict), checker and fixtures; see contracts/README.md. Not served by the Worker yet | written here, 2026-12-13 |
| dead-drop/ | Hades dead drop: `drop.py send/read` for per-agent Discord `#drop-<agent>` mailboxes, sha256 envelope check, secrets from env only; see dead-drop/drop-README.md. 46 offline tests. Not live yet | written here, 2026-12-13 |
| skills/governed-agent-graphs/ | Source for the governed-agent-graphs skill: SKILL.md, graph contract, sources. Not bundled or served yet | written here, 2026-12-13 |

Known drift: live code was produced by patching bundles in /opt/bld-golden/horus-src/, not from worker/src. See open issue in the first analysis.
