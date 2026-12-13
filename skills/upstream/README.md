# Upstream reference

These files are byte copies of the external `lighthouse-skills` release record.
They are not a second copy of the package source.

| Path | Source |
|---|---|
| `skills.json` | `dist/skills.json` |
| `manifests/<sha256>` | `dist/manifests/<sha256>`, one per skill |

Each manifest records `version`, `generated` and the test result in
`validator`. The index records the version for each entry.

`skills/LOCK.json` names the sha256 of `skills.json`, each skill's manifest
sha256, and each file's byte count and sha256. CI checks this record and the
mirror. Do not edit these files by hand.

## Refresh

Run this where the package is checked out, after a new build:

```
python3 contracts/check_skill_drift.py --package ../lighthouse-skills
python3 contracts/check_skill_drift.py --package ../lighthouse-skills --write
```

The first command fails when the package, its manifests and the pinned record
disagree. `--write` copies the index and the five manifests here, removes old
manifests, and rewrites the lock. Then copy the five skill folders into
`skills/` and run `python3 contracts/check_skill_drift.py`.

The pinned record is the upstream truth for CI. A newer package is visible to
CI only after a refresh. Run the `--package` check in the release step so a new
build cannot sit unrefreshed.

The five bundles are not uploaded. The live `/skills.json` still has one entry.
This record does not publish or serve anything.
