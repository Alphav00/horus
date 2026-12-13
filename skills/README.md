# Skills source

Each directory holds the source of one skill. This directory is not served.

The five lighthouse skills are mirrored here so CI runs their suites. The
package outside this repo stays the source of record.

`LOCK.json` pins every mirrored file: its byte count and byte sha256, taken
from the package's `dist/manifests/<sha>` record. CI runs
`contracts/check_skill_drift.py` on every push and pull request to `main`. A
changed, added or deleted file under `skills/<name>/` fails unless `LOCK.json`
changes in the same commit.

CI cannot see a newer external package. Where the package is checked out, run:

```
python3 contracts/check_skill_drift.py --package ../lighthouse-skills
python3 contracts/check_skill_drift.py --package ../lighthouse-skills --write
```

The first form fails when the package, its manifests and the lock disagree. The
second form rewrites the lock after a new package build.

A skill is published only after it is bundled, hashed and stored at
`/v1/manifests/<sha256>` and `/v1/artifacts/<sha256>.zip` on the Horus Worker. The
`SKILLS` list in `worker/src/worker.js` names what is served. Adding files here does
not publish, deploy or serve them.
