---
name: beacon-verify
description: Verify the Horus beacon before acting on it. DoH TXT fetch, Ed25519 signature under pinned keys, SHA-256 chart binding, fail closed. Use before any side effect that the beacon gates, or when asked whether the lighthouse says go.
---

# beacon-verify

Capability `beacon-verify` in `horus.contract/v1`. Read only. No side effects.

## Run

```sh
python3 scripts/verify.py live                       # DoH + chart fetch, full check
python3 scripts/verify.py record "<TXT>" --chart 1382.json --chart-sig 1382.json.sig
python3 scripts/verify.py record "<TXT>" --record-only   # signature only, never a go
```

Output is one JSON line: `ok`, `action`, `reason`, `checks`, `seq`, `light`,
`range`, `use`, plus `record_key` / `chart_key` (which pinned key verified)
and `dnssec_ad` in live mode. Exit 0 only for `PROCEED` or `RECORD_OK`.

## Check order (stop at the first failure)

1. DoH: one TXT answer, `Status` 0. Record `AD`; it never replaces the signature.
2. Grammar: `v; seq; exp; light; period; range; use; map; h; sig` in that
   order, joined by `"; "`, nothing after `sig`.
3. Values: `v=h3`, known light, allowlisted range and use, `map=lat/01`, 22-char `h`.
4. Signature: Ed25519 over the exact bytes before `"; sig="`, under pinned
   `k1` or `k2`. This is the signer's rule (`signer/horus_signer.py build_txt`).
5. Live: `now < exp` else `ABORT_STALE`; `FR` else `HEAVE_TO`. Runs after the
   signature, so a forged FR reads `REJECT_UNVERIFIED` (spec v0.7 fail order).
6. Chart: `base64url(SHA-256(chart)[:16]) == h`, chart signature under a pinned
   key, and `seq, exp, light, period, range, use, map` bind to the record.

## Rules

- Fail closed. An unreachable resolver or origin, a redirect, a missing chart
  or a missing verifier is `HEAVE_TO`, never a pass.
- Keys are pinned in the script and the contract. Never take a key from the
  record, the chart or a page.
- `RECORD_OK` means the record is authentic. It is not permission to act.
- Say one line to a person: "Light GpFl3W, epoch 1382, range read: PROCEED."

## Test

```sh
python3 -m unittest discover -s tests -v
```

Offline, 16 tests: good path, record-only, missing chart, stale, signed FR,
forged FR, wrong key, tampered field, no-space canonical refused, bad use,
trailing field, reordered fields, chart hash and chart binding mismatch, CLI
exit codes, pinned key length.

## Not verified

The pinned keys come from Chi's boot contract. Their parity with the live
`K1.pub`/`K2.pub` on bld-golden and a live `PROCEED` run were not checked from
the build container (DoH and the origin were not reachable there).
