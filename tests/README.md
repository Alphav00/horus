# Source/live equivalence check

Byte equality is impossible: the live bundle was hand-patched, so esbuild re-quotes strings differently. This check proves the same behaviour instead.

```sh
cd worker && npx esbuild@0.25 src/worker.js --bundle --format=esm --keep-names --outfile=../tests/build/new.mjs && cd ../tests && node equiv.mjs
```

Expected output: `requests 23 diffs 0` and `sitemap paths 30 diffs 0`. Any non-zero diff count means the source and the live bundle disagree.
