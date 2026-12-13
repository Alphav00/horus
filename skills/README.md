# Skills source

Each directory holds the source of one skill. This directory is not served.

A skill is published only after it is bundled, hashed and stored at
`/v1/manifests/<sha256>` and `/v1/artifacts/<sha256>.zip` on the Horus Worker. The
`SKILLS` list in `worker/src/worker.js` names what is served. Adding files here does
not publish, deploy or serve them.
