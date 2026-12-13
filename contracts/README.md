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

The `$id` (https://horus.pathofphi.com/contracts/silas-vance-answers.schema.json) is not served
yet: the deployed Worker answers 404 for `/contracts/`. Serving it is a Worker deploy, which needs
Chi's "go".

Canonical sha256 (keys sorted, compact separators, UTF-8):
`e19d763fc33b1c14312dacd2af69f4b39f20e88f80ab886330120c83f67a1900`.
The Open WebUI filter "Thinking Toggle" in
[Alphav00/bld-golden](https://github.com/Alphav00/bld-golden) (`thinking-toggle/`) embeds a copy
and its tests pin this hash, so change both together.

### Check

```
python3 -m pip install "jsonschema==4.26.0"
python3 contracts/check.py --self-test          # every examples/valid passes, every examples/invalid fails
python3 contracts/check.py a.json b.json       # exit 0 only if every file is valid
```

`examples/invalid/` holds one file per rule; each breaks that one rule.

## Zero-placeholder gate (ZP-01..06)

`zp-rules.json` is the one rule table for the gate. The Worker (`worker/src/zp.js`, bundled by
esbuild), the signer (`signer/horus_signer.py`, before it signs a chart) and `check.py` all read
it, so they cannot drift. The rules map `.boot/standards.md` section 2 (Chi, 2026-12-09):

| Rule | Rejects |
|---|---|
| ZP-01 | Placeholder and template markers: brace names, double-brace and dollar-brace templates, insert, to-do and to-be-decided tags, the bare to-be-decided and fix-me markers, and to-do comments (exact patterns in zp-rules.json) |
| ZP-02 | Ellipsis stubs (three dots or U+2026), except spread syntax and UI hints that start with Paste, Enter, Search, Filter or Loading |
| ZP-03 | Empty or no-op handlers: empty inline handlers, inline handlers that only return false, function bodies that are empty or only return or log |
| ZP-04 | Hardcoded KPIs (total_nodes, failing_nodes, max_heartbeats or boundary_leaks elements holding a digit) and static table body rows |
| ZP-05 | U+FEFF byte order mark anywhere (`utf8_bom_count`) |
| ZP-06 | HTML entities, named or numeric (`html_entity_count`) |

Scope (Chi, 2026-12-09): Worker uploads and approvals enforce only the table's `upload_rules`,
ZP-01 and ZP-05. The signer, before it signs a chart, and `check.py` enforce all six.

Each evaluator returns `zp_checks` in the shape of gate-zp-macro. A missing or malformed table
fails closed. `zp-fixtures/fail/` holds files that each fail exactly the rule they are named
after; `zp-fixtures/pass/` holds files that pass every rule. The rule table, its tests and the
fixtures contain the markers on purpose and are not themselves scanned.

```
python3 -m unittest contracts/test_zp.py      # fixtures, Python side
node tests/zp.mjs                             # fixtures, Worker side, and JS/Python parity
```

Deploy note: `signer/zp.py` and `signer/zp-rules.json` are byte copies of the files here
(`test_signer_copy_is_byte_identical` keeps them equal; change both together), so copying
`signer/*` to `/opt/bld-golden/horus/signer/` deploys the gate with the signer. The signer loads
the gate only when it signs a chart: if the files are missing it refuses to sign that chart, and
the `_swarm` renewer, which imports the signer module, still starts.

Every repeat in the table is bounded and whitespace is the ASCII class only, so the gate stays
linear on large uploads and the Worker (JavaScript) and the signer (Python) give the same verdict.
`test_rules_have_no_unbounded_repeats_or_unicode_whitespace` enforces both.

## HorusSkillManifest

`skill-manifest.schema.json` (JSON Schema 2020-12) is the install contract for a skill manifest:
one `files` entry per file in the bundle, each with its relative path, byte count and sha256.

Strict by design:

- closed objects at the root, in `zip` and in each file entry;
- `files`: 1 to 512 entries; each path is relative, 1 to 512 characters, with no leading or
  trailing slash, no backslash, no control character, and no empty, `.` or `..` segment;
- `bytes`: 0 to 8 MiB per file; `sha256`: 64 lowercase hex characters;
- `uniqueItems` on `files`, but two entries with the same path and different bytes are only
  caught by `check_skill_manifest.py`, which also enforces the 64 MiB total cap;
- `skill` is a lowercase slug; `zip.file` is a bundle name with no directory part.

The schema cannot see the bundle. Before install the client checks the downloaded zip against
the manifest: every listed path appears exactly once, with the promised byte count and sha256,
no extra file appears, no path is unsafe, and the archive has at most 2048 entries. The
lattice-edge `SkillManifestVerifier` does this and stops before any write.

### Check

```
python3 -m pip install "jsonschema==4.26.0"
python3 contracts/check_skill_manifest.py --self-test
python3 contracts/check_skill_manifest.py manifest.json
```

`examples/skill-manifest/valid/live-2026-12-13.json` is the manifest served for
`master-blok-generator` v0.2 (13 files, 77,383 bytes); the test pins that shape.

The `$id` is not served yet: the deployed Worker answers 404 for `/contracts/`.
