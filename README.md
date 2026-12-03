# Horus Lattice Beacon — source mirror

Private mirror. No keys, tokens or secrets (scanned before push). Deploys still run from bld-golden and each needs Chi's "go".

| Path | What it is | Source |
|---|---|---|
| live/worker.bundle.js | **Exactly what is deployed** as Worker `horus` (sha256 prefix 123198d951627da8, matched against Cloudflare 2026-11-29) | /opt/bld-golden/horus-src/lh015/worker.lighthouse-015.js |
| worker/src/*, worker/wrangler.jsonc | Last unbundled source on disk (2026-11-24). **Stale**: lacks /v1 upload point and /skills | /opt/bld-golden/horus/worker/ |
| signer/* | bld-golden signer, swarm scripts, chart templates | /opt/bld-golden/horus/signer/ |
| contracts/* | SilasVanceAnswerSet JSON Schema (strict), examples and `check.py`; see contracts/README.md. Not served by the Worker yet | written here, 2026-11-30 |

Known drift: live code was produced by patching bundles in /opt/bld-golden/horus-src/, not from worker/src. See open issue in the first analysis.
