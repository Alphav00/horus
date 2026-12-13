# Skills source

Each directory holds the source of one skill. This directory is not served.

The five lighthouse skills are mirrored here so CI runs their suites. The
package outside this repo stays the source of record.

A skill is published only after it is bundled, hashed and stored at
`/v1/manifests/<sha256>` and `/v1/artifacts/<sha256>.zip` on the Horus Worker. The
`SKILLS` list in `worker/src/worker.js` names what is served. Adding files here does
not publish, deploy or serve them.
