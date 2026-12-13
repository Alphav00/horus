---
name: deterministic-code-review
description: Run a deterministic code review gate for a change to main. Use when a pull request needs a repeatable verdict, when receipts, placeholders, skipped tests or undeclared files must block a merge, or when the same review input must always give the same result.
---

# Deterministic Code Review by Horus

## Goal

Turn one review request into one fixed verdict: PASS, CHANGES or BLOCK. The same
request always gives the same bytes. A PASS means the change passed the gates
below. It does not mean the change is good in every way; it means the gates are
green and the review is independent.

## When to use

- A pull request needs a review that another agent can reproduce.
- A change must show that its receipts match the files it touched.
- A gate must stop placeholders, skipped tests, undeclared files or self-review.
- A reviewer needs one JSON record for the audit trail.

Do not use it to judge style or design. It checks the gates, not taste.

## Workflow

1. Collect the request:
   - `author` and `reviewer`: two different agent names.
   - `base_green`: true only when the base commit passed its checks.
   - `tests`: the command, the counts ran, failed, errors and skipped, and the
     ok flag.
   - `files`: each changed file with `path`, `bytes`, `sha256`, `declared`, and
     a `root` so the script can read and hash the real file. A receipt with no
     `root` is unverified and blocks.
   - `gates`: each gate with `name`, `ok` and `detail`.
   - `diff`: the unified diff, or `diff_files` and `forbidden_hits`.
   - `allow`: explicit `path` and `token` pairs for a reviewed exception.
   - `tests`, `files` and `gates` are required. `files` and `gates` must not
     be empty.
   - Give a `diff` or at least one `forbidden_hits` entry. A request with no
     scan is invalid.
2. Run `python3 scripts/review_gate.py request.json`.
3. Read the verdict. BLOCK stops the merge. CHANGES needs a fix and a new
   review. PASS can merge.
4. Fix every BLOCK and HIGH finding. Do not remove a gate to get a PASS.
5. Re-run on the new input. Keep the JSON record with the change.

## Rules

- Fixed order: author differs from reviewer, base green, receipts match, diff
  files declared, no placeholder, no forbidden token, no skipped test, gates
  pass, tests pass.
- A PASS is invalid when the author and reviewer are the same. No allow entry
  can clear this.
- A receipt is `bytes` and `sha256` taken from the file, not a claim. The script
  reads the file under `root` and checks both. A receipt with no `root` is
  unverified and blocks.
- Scan added diff lines only. A removed line cannot add a forbidden token.
- The diff headers name every changed file. Every changed path must have a
  declared receipt, even when it only deletes lines.
- The allow list is exact: one path and one token. There are no wildcards.
- Booleans are JSON `true` or `false`. A string such as `"false"` is invalid
  input.
- A PASS needs a test run, at least one file, at least one gate, and a diff or
  an explicit hit. An empty request cannot pass.
- Unknown fields are invalid input. A malformed or unknown hit is invalid
  input.
- A placeholder is a BLOCK. A forbidden token or a red test is CHANGES.
- A failed gate, a bad receipt, an undeclared file or a skipped test is BLOCK.
- The default forbidden tokens are `TODO`, `FIXME`, `TBD`, `XXX`,
  `PLACEHOLDER`, `CHANGEME`, `@Disabled`, `@Ignore`, `xit(`, `xdescribe(`,
  `|| true` and `set +e`.
- The gate also blocks an unresolved template marker: two opening braces, or an
  insert tag. These are BLOCK.
- Every finding has an id, a level, a code, a detail and evidence. Every check
  has a name, an ok flag and a detail.
- The output is JSON with sorted keys. The same input gives byte-identical
  output.

## Output

```json
{
  "checks": [
    {
      "detail": "author and reviewer differ",
      "name": "author_differs_from_reviewer",
      "ok": true
    }
  ],
  "findings": [
    {
      "code": "FORBIDDEN_TOKEN",
      "detail": "forbidden token 'FIXME'",
      "evidence": "src/a.kt:3: FIXME",
      "id": "H1",
      "level": "HIGH"
    }
  ],
  "verdict": "CHANGES"
}
```

The command exits 0 for PASS, 1 for CHANGES or BLOCK, and 2 for bad input.

## Verification

- Run `python3 -m unittest discover -s tests -v` from this folder.
- The suite covers a clean PASS, a placeholder, a receipt mismatch, a skipped
  test, an undeclared file, self-review, an allow entry, a red test, a failed
  gate, stable output, string booleans, missing files/gates/tests, an empty
  diff, an explicit hit, a skipped count, test errors, a declared false, a
  default token, unknown fields, a malformed hit, an unverified receipt, an
  undeclared diff path, a plain unified diff and a quoted diff path.
- Check one request by hand: run the script twice and compare the bytes with
  `cmp`.
- A test that does not fail on the bad input is not a test.

## Files

- `scripts/review_gate.py`: the pure review function and the command line.
- `assets/review.schema.json`: the request and result shape.
- `tests/test_review_gate.py`: the unit tests.
