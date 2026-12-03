# Contracts

## SilasVanceAnswerSet

`silas-vance-answers.schema.json` (JSON Schema 2020-12) is the contract for operator answers:
each answer names a question, the chosen option, a rationale and at least one Lattice citation.

Strict by design:

- closed objects (`additionalProperties: false`) at the root and in each answer;
- `answers`: 1 to 500, no two identical; `citations`: 1 to 32 per answer, no duplicates;
- `question_id`: letters, digits and `. _ : -`, starting with a letter or digit, at most 128;
- `selected_choice`: 1 to 256 characters, no leading or trailing whitespace;
- `rationale`: 1 to 4000 characters with visible text;
- each citation: a URL or a Biblios/Lattice path, 1 to 2048 characters, no whitespace.
  Write a space inside a path as `%20` (for example `Biblios/Lattice/My%20Note.md`), so every
  citation stays one machine-checkable token.

Two rules JSON Schema cannot carry are enforced by `check.py`:

- `question_id` is unique across answers;
- patterns are read as ECMA-262 regexes, as JSON Schema defines them: `$` does not match
  before a final newline, and `\s` is ECMA's whitespace set (it includes U+FEFF; it excludes
  U+001C-U+001F and U+0085). Python's `jsonschema` alone accepts `"q1\n"` as a question id and
  `"\uFEFFB"` as a choice. `examples/valid/ecma-whitespace-edge.json` and
  `examples/invalid/bom-padded-choice.json` cover this.

The `$id` (https://horus.pathofphi.com/contracts/silas-vance-answers.schema.json) is served by the
Worker once `deploy/worker.candidate.js` is deployed (a deploy needs Chi's "go"). The Worker embeds
this file; after editing it, run `node tools/gen-contract.mjs` (and `--check` in review).

Canonical sha256 (keys sorted, compact separators, UTF-8):
`e19d763fc33b1c14312dacd2af69f4b39f20e88f80ab886330120c83f67a1900`.
The Open WebUI filter "Thinking Toggle" in
[Alphav00/bld-golden](https://github.com/Alphav00/bld-golden) (`thinking-toggle/`) embeds a copy
and its tests pin this hash, so change both together.

### Check

```
python3 -m pip install "jsonschema==4.26.0"
python3 contracts/check.py --self-test          # every examples/valid passes, every examples/invalid fails
python3 contracts/check.py answers.json ...     # exit 0 only if every file is valid
```

`examples/invalid/` holds one file per rule; each breaks that one rule.
