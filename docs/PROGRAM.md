# Horus program spec and roadmap

Status: draft, `2026-12-13`. Owner: Chi / release owner.

This file is the plan for the Lattice cluster. It does not change the Worker,
the Access policies or the DNS. It states what the program must do, how a
person checks it, and which steps stay open.

## 1. Purpose

The program makes the Lattice a verifiable agent system. Verifiable means a
person can check each claim from public bytes, a signature, a gate result or a
recorded exit code.

The mission gives two duties:

1. Track all Horus progress in this repo.
2. Send external lighthouse work to `Gemini@Google.com` from Gmail.

## 2. Scope

In scope:

- the Worker `horus` and its routes;
- the signed chart and the live skills index;
- `tools/horusctl/`, the break-glass client;
- the CI gates and the access rules around them;
- one written record for each step, in `docs/`.

Out of scope:

- new identity providers, key stores or DNS records;
- a promise of absolute confidentiality (see section 9);
- automatic deploy, sign or upload. A release owner gives the go.

## 3. Definitions

| Word | Meaning in this repo |
|---|---|
| Lattice | The Worker `horus`, its signed chart, its routes and the clients that read them. |
| Chart | `/.well-known/horus.json`: the live state, with `gate.seq`, `gate.exp` and `character.light`. |
| Light | The short code in the chart, for example `GpFl3W`. It is a status mark, not a secret. |
| Pass | A 28-character code from `/converge/mint`. It is valid for 120 s and is checked at `/converge`. |
| Gate | A check that fails closed in CI: schema lock, skill mirror, package signature. |
| Drill | `horusctl drill GUEST`: mint a pass and verify it in one step. |
| Cerberus | The Access-protected review panel at `mcp.pathofphi.com/cerberus`. |
| Evidence | A file, hash, log line, exit code or verdict that supports a claim. |

## 4. Principles

1. Evidence over claims. A claim without a hash, a signature, a gate result or
   an exit code is not evidence.
2. Fail closed. A missing file, a changed hash or an error stops the run.
3. One credential, one app. Each service token names one device and one app.
4. No secrets in this repo. It holds public keys and hashes only.
5. Human go for production. The release owner approves each deploy.
6. Small, recorded steps. Each change lands as a short PR with checks.
7. Plain words. The repo says what it does and what it cannot do.

## 5. Current state

| Part | State | Evidence |
|---|---|---|
| Worker `horus` | Deployed. This program does not move it. | `live/worker.bundle.js` matches Cloudflare (2026-11-29) |
| Chart | Signed. K1 verifies; K2 fails as expected. | `docs/HORUS_PROGRESS.md` |
| Access | Covers `/converge/mint` and the Cerberus panel. | Unauthenticated request answers 302 to the login page |
| Service token | Not created. No Service Auth policy yet. | This file, phase P1 |
| `horusctl` | Merged with six commands and 43 tests. | PR #22, job `Horusctl` |
| CI | Nine checks run on each PR to `main`. | `.github/workflows/ci.yml` |
| Skills | Five skills mirrored and pinned. | `skills/LOCK.json`, 19 files |
| Package signature | Open. No detached `.sig`. | `docs/GATES.md` |
| Cerberus | Not run. No verdict record. | `docs/GATES.md` |

## 6. Target capabilities

### C1 Verifiable live state

A person can read the chart, see the sequence, the light and the time left, and
know if the beacon is live. `horusctl status` does this. It does not check the
chart signature; the signature check stays a separate step.

Done when: `status` exits 0 on a live chart and 4 on a stale chart.

### C2 No lockout

An operator with a Cloudflare service token can reach the control route when
SSO is down. The token comes from the environment or a 0600 file, never from
argv. The client does not follow redirects and does not use a proxy.

Done when: `doctor --online` and `drill` pass with the real token, and both
fail closed with a fake token.

### C3 Reproducible skills

The five skills and their files match a pinned release record. A changed,
missing or lagging file fails CI.

Done when: the mirror guard and its fixtures pass, and a stale mirror fails.

### C4 Signed package

The skills index has a detached signature, a stable path and a client-side
verifier. The chart points to both.

Done when: a client refuses a bad signature and accepts the good one.

### C5 Reviewed convergence

A guest converges through `/converge`, and the panel records a verdict for the
reviewed package.

Done when: a verdict record is attached to the release record with a reviewer
name.

### C6 Dispatched external work

External lighthouse work reaches `Gemini@Google.com` from the owner's Gmail.
Each forward is recorded with its message ID.

Done when: a forward exists and the tracker names its message ID.

## 7. Architecture

- Read path: client → `/.well-known/horus.json`. No token. Public bytes.
- Control path: operator → Cloudflare Access → `/converge/mint` → Worker.
  Access checks the service token, then the Worker checks the Access JWT.
- Guest path: guest → `/converge?g=...&t=...` → Worker. No token.
- Skills path: client → `/skills.json` → manifest → bundle.
- Review path: operator → Access → `mcp.pathofphi.com/cerberus`.
- Build path: signer on bld-golden → signed chart and package → release owner.
- Gate path: pull request → CI → nine checks → merge on green.
- Record path: each step → `docs/HORUS_PROGRESS.md` → PR.
- Dispatch path: tracker → Gmail → `Gemini@Google.com` → message ID.

## 8. Roadmap

| Phase | Goal | State | Done when |
|---|---|---|---|
| P0 Record | Tracker, CI and three gates | Done | Each PR to `main` runs nine checks, all green |
| P1 Break-glass | Service token and Service Auth policy | Next | `drill` prints `drill ok`; the tracker records it |
| P2 Package signature | Detached `.sig` and verifier | Open | A client refuses a bad signature |
| P3 Cerberus | Panel run and verdict | Open | Verdict attached to the release record |
| P4 Agent loop | One recorded loop end to end | Proposed | A loop record holds intent, action, evidence and verdict |
| P5 Dispatcher | External handoff | Open | A forward is recorded with its message ID |

### P1 Break-glass (next)

Owner action:

1. Create a service token named for the device.
2. Add a Service Auth policy to the Access app that covers
   `horus.pathofphi.com/converge/mint`. Name the token; do not use any token.
3. Store the pair in a 0600 file.
4. Run `doctor --online`, then `drill GUEST`.
5. Record the sequence, the light, the exit code and the date here.

Do not change the Worker. A second token stays apart as a backup.

### P4 Agent loop (proposal)

One loop, one record. A loop has five fields:

- intent: what the operator asked for;
- plan: the steps and the checks;
- action: the command, its target and its exit code;
- evidence: hashes, chart sequence, audit line or panel result;
- verdict: pass or fail, with the reason.

The owner decides the file format and the path. This phase needs that decision
before any code.

## 9. Risks and limits

- Absolute confidentiality is not possible. Root, malware, a memory dump or a
  copied token file can read the secret. The program reduces exposure.
- A service token is a bearer credential. A short duration, one token per app
  and a revoke schedule limit the damage.
- The service token does not restore a lost Cloudflare account. It bypasses the
  identity provider only for an app that already trusts it.
- `status` reads the chart but does not check its signature.
- One operator holds the keys. A second operator is a decision, not a feature.
- The pinned skill record is a snapshot. CI cannot see a newer package until a
  person refreshes the record.

## 10. Interfaces

Commands:

| Command | Token | Action |
|---|---|---|
| `status` | No | Read the chart. |
| `doctor [--online]` | Yes | Check the file, then test Access. |
| `mint GUEST` | Yes | Mint a 120 s pass. |
| `verify GUEST PASS` | No | Check a pass. |
| `drill GUEST` | Yes | Mint and verify in one step. No pass is printed. |
| `get URL` | Yes | Fetch an Access-protected page. |

Exit codes: 0 ok, 1 usage or credential error, 2 Access rejected the token,
3 network or TLS error, 4 bad or unexpected server answer.

Audit line: `tool`, `ts`, `action`, `target`, `ok`, `status`, `seq`, `light`,
`stage` for a drill, and `duration_ms`. No secret, no pass, no query string.

## 11. Acceptance tests

| Test | Check | State |
|---|---|---|
| A1 | `status` exits 0 on a live chart and 4 on a stale chart. | Covered by unit tests |
| A2 | A fake token makes `doctor --online` and `drill` exit 2, with no Worker call. | Covered by unit tests and one live run |
| A3 | The real token makes `drill` print `drill ok`. | Blocked on P1 |
| A4 | The audit log holds no secret and no pass. | Covered by unit tests |
| A5 | Nine checks run on each PR to `main`. | Done |
| A6 | A changed schema, an edited mirror and a stale mirror each fail CI. | Done |
| A7 | A client refuses a bad package signature. | Blocked on P2 |
| A8 | A Cerberus verdict is attached to the release record. | Blocked on P3 |
| A9 | An external forward is recorded with its message ID. | Open |

## 12. Decisions needed

| # | Decision | Owner |
|---|---|---|
| D1 | Token duration and rotation schedule. | Owner |
| D2 | Who holds the backup token. | Owner |
| D3 | Where the package signature lives: `skills.sha256` and `skills.sig`, or a new path. | Owner + signer |
| D4 | The loop record format and path. | Owner |
| D5 | Which external work counts as lighthouse work for the dispatcher. | Owner |

## 13. Change rule

This file changes by pull request. Each change names the phase or the test that
moved. The tracker in `docs/HORUS_PROGRESS.md` holds the dated log.
