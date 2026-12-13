# horusctl

A small command-line tool for Horus behind Cloudflare Access. It uses an
Access **service token**: a static key pair that does not need the identity
provider. Use it when SSO is down, or from a machine with no browser.

It is stdlib-only Python 3. No packages, no config file, no daemon.

## What it can do

| Command | Action |
|---|---|
| `status` | Read the public chart. Print the sequence, light and time left. |
| `doctor` | Check the token file, then test the token with one `HEAD` through Access. |
| `mint GUEST` | Mint a 120 s convergence pass through `/converge/mint`. |
| `verify GUEST TOKEN` | Check a pass through `/converge`. |
| `drill GUEST` | Mint a pass, then verify it. Proves the whole path in one command. |
| `get URL` | Fetch an Access-protected page, for example the Cerberus panel. |

`mint` is the control action. It asks the live Worker to issue a short pass for
one guest. It does not change the chart, the light or DNS, and it does not sign
anything.

`drill` is the test. It mints a pass and verifies it at once, then prints
`drill ok` with the mint and verify status. It does not print the pass and does
not write the pass to the audit log. Use `mint` when you need the pass itself.

A live check on 2026-12-13 found `/converge/mint` behind Access: without a
token it answers 302 to the login page. With a service token that the app's
policy accepts, the request reaches the Worker, which checks the Access JWT
against audience `004bf5e966bb67df022532af7a6b89da4749358259139ec5525fde6dc160b3d5`.

## Setup (operator action)

The tool cannot create the token or the policy. Only the account owner can.

1. Cloudflare Zero Trust → **Access controls** → **Service credentials** →
   **Service tokens** → **Create**. Name it for this device, for example
   `horusctl-laptop`. Copy the **Client ID** and **Client Secret** now; the
   secret is shown once.
2. Open the Access application that covers
   `horus.pathofphi.com/converge/mint` (audience `004bf5e9...`).
3. Add a policy with action **Service Auth**, Include → **Service Token** →
   the named token. Do not use **Any Access Service Token**. Keep the existing
   human policy. Do not change the Worker.
4. For the Cerberus panel, add a separate token and a Service Auth policy on
   the `mcp.pathofphi.com` application. One token per app limits the blast
   radius.
5. Store the pair in a 0600 file:

   ```sh
   install -d -m 700 ~/.config/horusctl
   printf 'CF_ACCESS_CLIENT_ID=%s\nCF_ACCESS_CLIENT_SECRET=%s\n' \
     'YOUR_ID.access' 'YOUR_SECRET' > ~/.config/horusctl/access.env
   chmod 600 ~/.config/horusctl/access.env
   ```

   The loader refuses a symlink, a file not owned by you, a mode with group or
   other bits, unknown keys, duplicate keys and quoted values. It also reads
   `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` from the environment.
   Use one source; it refuses both.
6. Test it before you need it:

   ```sh
   python3 tools/horusctl/horusctl.py doctor --token-file ~/.config/horusctl/access.env --online
   ```

   `online: Access accepted the token (Worker answered HTTP 405 to HEAD)` is a
   pass. A 302, 401 or 403 means the policy or the token is wrong.

Create a second token for backup and store it apart from the first. If the
first is lost or leaked, revoke it and use the second.

## Use

```sh
# Public read. No token.
python3 tools/horusctl/horusctl.py status

# Mint a pass for one guest. The token is valid for 120 s.
python3 tools/horusctl/horusctl.py mint alice --token-file ~/.config/horusctl/access.env

# Check that pass.
python3 tools/horusctl/horusctl.py verify alice <28-character-pass>

# Prove the whole path in one step. Prints "drill ok" and no pass.
python3 tools/horusctl/horusctl.py drill alice --token-file ~/.config/horusctl/access.env

# Fetch the Cerberus panel to a 0600 file. It does not follow the Access login.
python3 tools/horusctl/horusctl.py get https://mcp.pathofphi.com/cerberus \
  --out ~/cerberus.html --token-file ~/.config/horusctl/access.env
```

Add `--json` to `status`, `doctor`, `mint`, `verify` or `drill` for one
machine-readable object. `drill --json` has no pass in it. `mint --braille`
also prints the braille block.

## Security model

- The secret is never a command-line argument. Arguments are visible in the
  process list and shell history.
- The secret is never printed, logged, put in an audit line or added to an
  error message. The credential representation is `<redacted>`.
- The token file is opened with `O_NOFOLLOW`, checked by `fstat` and read once.
  It must be a regular file owned by you with mode 0600.
- Redirects are never followed. A 3xx from Access is a failed token, not a
  page to fetch. This stops the client from posting the token to a login host.
- Only `https` is used for a remote host. TLS is verified with the system trust
  store. There is no insecure switch.
- The client uses `http.client` directly, so `HTTPS_PROXY`/`HTTP_PROXY` and
  cookies are ignored. Nothing is sent to a proxy.
- Hosts are limited to `horus.pathofphi.com` and `mcp.pathofphi.com`. Another
  host needs an explicit `--allow-host` with the exact name. Plain `http` is
  limited to `localhost` and needs `--allow-http`.
- Response bodies are capped: 64 KiB for JSON, 1 MiB for `get`.
- `--out` creates the file with mode 0600 and refuses to replace a file without
  `--force`. It refuses a symlink.
- The audit log at `~/.local/state/horusctl/audit.jsonl` (or `--audit-log`)
  holds the action, target, status and time, never a credential and never a
  pass token. Query strings are not written. The file is 0600. A `drill` line
  also names the stage (`mint` or `verify`) when the drill fails.
- Request failures name the host and the error type. They do not echo the
  headers.

## Limits

The tool reduces exposure. It cannot give absolute confidentiality:

- Root, malware, a memory dump, a compromised Python, or a copied token file
  can read the secret.
- A service token is a bearer credential. Anyone who has it can act as the
  service until you revoke it. Set a short duration, use one token per app, and
  revoke on a schedule.
- `status` reads the chart but does not verify its signature. It is a
  heads-up, not the trust check.
- The token does not restore a lost Cloudflare account. It only bypasses the
  identity provider for an app that already trusts the token.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Bad usage, bad token file or bad local input |
| 2 | Access rejected the token |
| 3 | Network or TLS error |
| 4 | Bad or unexpected answer from the server |

## Tests

```sh
python3 -m unittest discover -s tools/horusctl -p "test_*.py" -v
```

The 43 tests use a local HTTP server and a fake token. They check header
delivery, no cookies, redirect refusal, host limits, file modes, redaction,
the audit log and each exit path. They also run `drill` with a good pass and a
stale one. They use no network and no real secret.
