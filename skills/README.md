# Skills source

Each directory holds the source of one skill. This directory is not served.

The five lighthouse skills are mirrored here so CI runs their suites. The
package outside this repo stays the source of record.

`upstream/` holds the package's release record: `skills.json` and the five
content-addressed manifests, copied by an explicit refresh. `LOCK.json` pins
the index sha256, each skill's manifest sha256 and every file's byte count and
sha256. CI runs `contracts/check_skill_drift.py`. It fails on a changed, added,
missing or extra mirror file, and on a mirror that lags the pinned release. The
error names the skill and file. `contracts/test_skill_drift.py` covers the
faithful, stale, edited, added, missing and bad-lock cases.

The record is a snapshot. CI cannot see a newer package until it is refreshed:

```
python3 contracts/check_skill_drift.py --package ../lighthouse-skills
python3 contracts/check_skill_drift.py --package ../lighthouse-skills --write
```

See [`upstream/README.md`](upstream/README.md) for the provenance, steps and
limit.

A skill is published only after it is bundled, hashed and stored at
`/v1/manifests/<sha256>` and `/v1/artifacts/<sha256>.zip` on the Horus Worker. The
`SKILLS` list in `worker/src/worker.js` names what is served. Adding files here does
not publish, deploy or serve them.
