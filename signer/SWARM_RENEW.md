# _swarm renewal (SW-2 / G4-min)

`swarm_renew.py` keeps `_swarm.pathofphi.com` fresh, as spec v0.7 §0.3 requires. A systemd timer runs one tick every 120 s. A tick writes only when a renewal is due:

| Due when | Why |
|---|---|
| `now >= exp` | the record is STALE |
| `_horus seq - beacon > 3` | the beacon lags (MAX_BEACON_LAG, Chi 2026-12-09) |
| the record is about one beat (1800 s) old | normal renewal |

A renewal bumps `seq` by one, sets `exp = now + 3600` and sets `beacon` to the live `_horus` seq. It keeps the light, the task and `h` unchanged.

## It never

- renews an FR record. Kill means renewals stop, and the record goes STALE on purpose.
- renews a record that has a board. G4-min handles STANDBY (`task=none`) only.
- changes the light, or DELETEs anything.
- writes without `--preapproved`. `--non-interactive` without `--preapproved` fails closed.
- runs beside `swarm_patch.py`. Both scripts take `/run/lock/horus-swarm.lock`.

## Install on bld-golden (needs Chi's go: this is the first live DNS write)

```sh
python3 /opt/bld-golden/horus/signer/swarm_renew.py --dry-run        # read only; prints the record it would write
cp signer/systemd/horus-swarm-renew.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now horus-swarm-renew.timer
journalctl -u horus-swarm-renew -n 20                               # expect SWARM_RENEWED seq 3 on the first tick
```

The service runs hardened (same set as `horus-signer.service`, plus `/run/lock` for the flock). To pick up a changed unit: copy it to `/etc/systemd/system/`, `systemctl daemon-reload`, and the next tick uses it.

**Rollback:** `systemctl disable --now horus-swarm-renew.timer`. Nothing is deleted. The last record expires within 3600 s and readers see STALE.

**Check (SW-3, a different agent):** read `_swarm` with DoH. Confirm AD is true, the signature verifies against SWARM.pub, `now < exp`, and `_horus seq - beacon <= 3`.

## Tests

`cd signer && python3 -m unittest -v test_swarm_renew.py` runs with no network, no vault and no Cloudflare. Note that one test in `test_horus_signer.py` (`test_defer_verify_sets_pending_without_sleeping`) already fails on `main` because it reads a hard-coded `/tmp/horus-repo` path. This change does not touch it.
