# Source/live equivalence check

Byte equality is impossible: the live bundle was hand-patched, so esbuild re-quotes strings differently. This check proves the same behaviour instead.

```sh
cd worker && npx esbuild@0.25 src/worker.js --bundle --format=esm --keep-names --outfile=../tests/build/new.mjs && cd ../tests && node equiv.mjs
```

Expected output: `requests 23 diffs 0` and `sitemap paths 30 diffs 0`. Any non-zero diff count means the source and the live bundle disagree.

## Contract route

After the esbuild step above:

```sh
node tools/gen-contract.mjs --check   # from the repo root
cd tests && node contracts.mjs
```

Expected: `ok` twice, then `other routes 60 diffs 0` and `checks 37 pass 37 fail 0`.

## Deploy script helpers

`deploy/cfstate.py` does every Cloudflare read for `deploy/deploy-contracts.sh` (GET only). Its
settings check compares `deploy/meta.json` (what the PUT sends) with the live `horus` settings and
prints a redacted diff (names and types for bindings, never values).

Offline tests (faked API, no token): `python3 -m unittest -v deploy/test_cfstate.py` from the repo root. Expected: `Ran 7 tests` / `OK`.
