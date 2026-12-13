#!/usr/bin/env python3
"""horusctl: break-glass control for Horus behind Cloudflare Access.

The tool sends a Cloudflare Access service token to an Access-protected app.
The token is a second key: it does not use the identity provider, so it works
when SSO is down or from a machine with no browser. It can:

  status   read the public chart and report whether the beacon is live
  doctor   check the token, and test it against Access with a HEAD request
  mint     mint a 120 s convergence pass for a guest through /converge/mint
  verify   check a convergence pass through /converge
  drill    mint a pass and verify it in one step, to prove the path works
  get      fetch an Access-protected URL (for example the Cerberus panel)

Security rules:
  - The secret comes from the environment or a 0600 file. Never from argv.
  - The secret is never printed, logged, audited or put in an error message.
  - Redirects are never followed. A 3xx from Access means the token failed.
  - Only https is used for remote hosts. Proxy environment variables are ignored.
  - Only the Horus and MCP hosts are allowed, unless --allow-host is given.
  - The TLS certificate is always verified. There is no insecure switch.
  - The audit log holds the action, target and status, never a credential.

This tool cannot promise absolute confidentiality. Root, malware, a memory
dump or a copied token file can still read the secret. Use a dedicated token,
keep the file at 0600, and revoke the token if it may have leaked.

Exit codes: 0 ok, 1 usage or credential error, 2 Access rejected the token,
3 network or TLS error, 4 bad or unexpected answer from the server.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import stat
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

VERSION = "1.0.0"
DEFAULT_BASE = "https://horus.pathofphi.com"
DEFAULT_AUDIT = "~/.local/state/horusctl/audit.jsonl"
ALLOWED_HOSTS = frozenset({"horus.pathofphi.com", "mcp.pathofphi.com"})
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
ENV_ID = "CF_ACCESS_CLIENT_ID"
ENV_SECRET = "CF_ACCESS_CLIENT_SECRET"
MAX_JSON = 64 * 1024
MAX_GET = 1 << 20

OK = 0
USAGE = 1
AUTH = 2
NETWORK = 3
UPSTREAM = 4

CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}\.access$")
SECRET_LEGACY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SECRET_CFAST_RE = re.compile(r"^cfast_[A-Za-z0-9]{48}$")
GUEST_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
PASS_RE = re.compile(r"^[a-p]{28}$")


class HorusError(Exception):
    code = UPSTREAM

    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class UsageError(HorusError):
    code = USAGE


class AuthError(HorusError):
    code = AUTH


class NetworkError(HorusError):
    code = NETWORK


class UpstreamError(HorusError):
    code = UPSTREAM


class StalePass(UpstreamError):
    """The pass is not valid now: too old, used, or unknown to the Worker."""


class Credentials:
    """A Cloudflare Access service token. The representation is always redacted."""

    __slots__ = ("_id", "_secret")

    def __init__(self, client_id: str, client_secret: str) -> None:
        if not CLIENT_ID_RE.fullmatch(client_id):
            raise UsageError("client id is not in the Cloudflare <id>.access format")
        if not (SECRET_LEGACY_RE.fullmatch(client_secret) or SECRET_CFAST_RE.fullmatch(client_secret)):
            raise UsageError("client secret is not a Cloudflare service token secret")
        self._id = client_id
        self._secret = client_secret

    def headers(self) -> dict[str, str]:
        return {
            "CF-Access-Client-Id": self._id,
            "CF-Access-Client-Secret": self._secret,
        }

    @property
    def secret_kind(self) -> str:
        return "cfast" if self._secret.startswith("cfast_") else "legacy hex"

    def __repr__(self) -> str:
        return "Credentials(<redacted>)"

    __str__ = __repr__


class Response:
    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


def read_credential_file(path: str) -> dict[str, str]:
    """Read KEY=VALUE pairs from a 0600 file owned by this user.

    Errors never echo a value.
    """
    p = Path(path).expanduser()
    try:
        if stat.S_ISLNK(p.lstat().st_mode):
            raise UsageError("credential file must not be a symlink")
    except OSError as exc:
        raise UsageError(f"credential file is not readable ({type(exc).__name__})") from None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(p, flags)
    except OSError as exc:
        raise UsageError(f"credential file is not readable ({type(exc).__name__})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UsageError("credential file must be a regular file")
        if os.name == "posix":
            if info.st_uid != os.getuid():
                raise UsageError("credential file must be owned by the current user")
            if info.st_mode & 0o077:
                raise UsageError("credential file must have mode 0600 (group and other bits are set)")
        chunks = []
        total = 0
        while total <= 4096:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    if total > 4096:
        raise UsageError("credential file is larger than 4096 bytes")
    try:
        raw = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError(f"credential file is not readable as UTF-8 ({type(exc).__name__})") from None

    values: dict[str, str] = {}
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.count("=") != 1:
            raise UsageError(f"credential file line {number} is not KEY=VALUE")
        key, value = line.split("=", 1)
        if key not in (ENV_ID, ENV_SECRET):
            raise UsageError(f"credential file line {number} has an unknown key")
        if key in values:
            raise UsageError(f"credential file line {number} repeats a key")
        if value != value.strip():
            raise UsageError(f"credential file line {number} has spaces around the value")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            raise UsageError(f"credential file line {number} must not quote the value")
        if not value:
            raise UsageError(f"credential file line {number} has an empty value")
        values[key] = value
    if set(values) != {ENV_ID, ENV_SECRET}:
        raise UsageError(f"credential file needs both {ENV_ID} and {ENV_SECRET}")
    return values


def load_credentials(token_file: str | None) -> tuple[Credentials, str]:
    env_id = os.environ.get(ENV_ID)
    env_secret = os.environ.get(ENV_SECRET)
    if token_file and (env_id is not None or env_secret is not None):
        raise UsageError(f"set either {ENV_ID}/{ENV_SECRET} or --token-file, not both")
    if env_id is not None or env_secret is not None:
        if not env_id or not env_secret:
            raise UsageError(f"set both {ENV_ID} and {ENV_SECRET}, or neither")
        return Credentials(env_id, env_secret), "environment"
    if not token_file:
        raise UsageError(f"no credentials: set {ENV_ID} and {ENV_SECRET}, or pass --token-file")
    values = read_credential_file(token_file)
    return Credentials(values[ENV_ID], values[ENV_SECRET]), f"file {token_file}"


def parse_target(raw: str, *, allow_http: bool = False, allow_hosts: list[str] | None = None):
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        raise UsageError("URL must not contain control characters")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise UsageError(f"bad URL ({type(exc).__name__})") from None
    if parts.scheme not in ("https", "http"):
        raise UsageError("URL must use https (plain http only for a local test)")
    if parts.username is not None or parts.password is not None:
        raise UsageError("URL must not contain user info")
    host = (parts.hostname or "").lower()
    if not host:
        raise UsageError("URL has no host")
    local = host in LOCAL_HOSTS
    if parts.scheme == "http" and not (allow_http and local):
        raise UsageError("URL must use https; plain http is allowed only for a local test (--allow-http)")
    if host not in ALLOWED_HOSTS and host not in set(allow_hosts or []) and not (allow_http and local):
        raise UsageError(f"host {host} is not allowed; pass --allow-host {host} if you trust it")
    try:
        port = parts.port
    except ValueError as exc:
        raise UsageError(f"bad port ({type(exc).__name__})") from None
    if parts.scheme == "https" and port not in (None, 443) and not (allow_http and local):
        raise UsageError("only port 443 is allowed for a remote host")
    return parts


def public_url(parts) -> str:
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def http_request(
    method: str,
    parts,
    creds: Credentials | None,
    *,
    timeout: float,
    limit: int,
    accept: str = "application/json",
) -> Response:
    """One request. No redirects, no cookies, no proxy, verified TLS."""
    if method not in ("GET", "HEAD"):
        raise UsageError("internal: method not allowed")
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    headers = {
        "User-Agent": f"horusctl/{VERSION}",
        "Accept": accept,
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    if creds is not None:
        headers.update(creds.headers())
    context = None
    conn = None
    try:
        if parts.scheme == "https":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(method, path, headers=headers)
        raw = conn.getresponse()
        body = raw.read(limit + 1)
        if len(body) > limit:
            raise UpstreamError(f"response is larger than the {limit}-byte limit")
        return Response(raw.status, {k.lower(): v for k, v in raw.getheaders()}, body)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise NetworkError(f"network error to {host}: {type(exc).__name__}") from None
    finally:
        if conn is not None:
            conn.close()


def parse_json(resp: Response) -> dict:
    try:
        value = json.loads(resp.body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise UpstreamError(f"response is not JSON ({type(exc).__name__})") from None
    if not isinstance(value, dict):
        raise UpstreamError("response is not a JSON object")
    return value


def check_auth(resp: Response) -> None:
    """Turn an Access rejection into a clear error. Never echoes the token."""
    if resp.status in (401, 403):
        raise AuthError(
            f"Access rejected the token (HTTP {resp.status}). Check the Service Auth "
            "policy, the token duration and that the token is enabled.",
            status=resp.status,
        )
    if 300 <= resp.status < 400:
        location = resp.headers.get("location", "")
        if "cloudflareaccess.com" in location:
            raise AuthError(
                "Access did not accept the token (redirect to the login page). "
                "Check the Service Auth policy and the token; the Worker was not reached.",
                status=resp.status,
            )
        raise UpstreamError(
            f"refusing redirect to {urlsplit(location).hostname or 'an unknown host'}",
            status=resp.status,
        )


def json_or_status(resp: Response) -> tuple[dict | None, str]:
    try:
        obj = json.loads(resp.body)
        if isinstance(obj, dict):
            return obj, str(obj.get("error") or obj.get("status") or "")
    except (ValueError, UnicodeDecodeError):
        pass
    return None, ""


def mint_pass(guest: str, creds: Credentials, args) -> dict:
    """Mint one pass through Access. Return the checked answer. Raise on failure."""
    parts = parse_target(
        base_url(args) + "/converge/mint?g=" + quote(guest, safe=""),
        allow_http=args.allow_http,
        allow_hosts=args.allow_host,
    )
    resp = http_request("GET", parts, creds, timeout=args.timeout, limit=MAX_JSON)
    if resp.status != 200:
        check_auth(resp)
        _, reason = json_or_status(resp)
        raise UpstreamError(
            f"mint answered HTTP {resp.status}" + (f" ({reason})" if reason else ""),
            status=resp.status,
        )
    mint = parse_json(resp)
    token, seq, light = mint.get("token"), mint.get("seq"), mint.get("light")
    not_after = mint.get("not_after")
    if not isinstance(token, str) or not PASS_RE.fullmatch(token):
        raise UpstreamError("mint answer has no valid token", status=resp.status)
    if isinstance(seq, bool) or not isinstance(seq, int) or not isinstance(light, str):
        raise UpstreamError("mint answer has no seq or light", status=resp.status)
    if isinstance(not_after, bool) or not isinstance(not_after, int):
        raise UpstreamError("mint answer has no not_after", status=resp.status)
    if mint.get("guest") != guest:
        raise UpstreamError("mint answer names a different guest", status=resp.status)
    return mint


def converge_pass(guest: str, token: str, args) -> dict:
    """Check one pass through the public /converge route. Return the answer."""
    parts = parse_target(
        base_url(args) + "/converge?g=" + quote(guest, safe="") + "&t=" + quote(token, safe=""),
        allow_http=args.allow_http,
        allow_hosts=args.allow_host,
    )
    resp = http_request("GET", parts, None, timeout=args.timeout, limit=MAX_JSON)
    if resp.status == 410:
        raise StalePass("pass is stale or invalid (HTTP 410); mint a new one", status=resp.status)
    if resp.status != 200:
        raise UpstreamError(f"verify answered HTTP {resp.status}", status=resp.status)
    obj = parse_json(resp)
    if obj.get("status") != "converged":
        raise UpstreamError("verify did not converge", status=resp.status)
    return obj


def audit(path: str | None, record: dict) -> None:
    if not path:
        return
    p = Path(path).expanduser()
    try:
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(p, flags, 0o600)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"horusctl: warning: audit log not written ({type(exc).__name__})", file=sys.stderr)


def emit(args, obj: dict, text: str) -> None:
    if getattr(args, "json", False):
        print(json.dumps(obj, sort_keys=True, separators=(",", ":")))
    else:
        print(text)


def audit_path(args) -> str | None:
    if args.no_audit:
        return None
    return args.audit_log or DEFAULT_AUDIT


def base_url(args) -> str:
    return args.base_url.rstrip("/")


def cmd_status(args) -> int:
    target = base_url(args) + "/.well-known/horus.json"
    parts = parse_target(target, allow_http=args.allow_http, allow_hosts=args.allow_host)
    started = time.monotonic()
    resp = http_request("GET", parts, None, timeout=args.timeout, limit=MAX_JSON)
    if resp.status != 200:
        raise UpstreamError(f"chart answered HTTP {resp.status}")
    chart = parse_json(resp)
    gate = chart.get("gate")
    character = chart.get("character")
    if not isinstance(gate, dict) or not isinstance(character, dict):
        raise UpstreamError("chart has no gate or character")
    seq, exp, light = gate.get("seq"), gate.get("exp"), character.get("light")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise UpstreamError("chart gate.seq is not a positive integer")
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise UpstreamError("chart gate.exp is not an integer")
    if not isinstance(light, str) or not light or len(light) > 16:
        raise UpstreamError("chart character.light is not a short string")
    left = exp - int(time.time())
    live = left > 0
    obj = {"seq": seq, "light": light, "exp": exp, "expires_in_s": left, "live": live}
    text = f"seq {seq}  light {light}  " + (f"expires in {left} s" if live else f"expired {-left} s ago")
    emit(args, obj, text)
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "status",
        "target": public_url(parts), "ok": live, "status": resp.status, "seq": seq,
        "light": light, "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return OK if live else UPSTREAM


def cmd_doctor(args) -> int:
    creds, source = load_credentials(args.token_file)
    print(f"credentials: {source}")
    print("client id: <redacted> (.access format)")
    print(f"client secret: <redacted> ({creds.secret_kind})")
    online = getattr(args, "online", False)
    if not online:
        print("online: skipped (pass --online to test the token against Access)")
        return OK
    parts = parse_target(
        base_url(args) + "/converge/mint?g=probe",
        allow_http=args.allow_http,
        allow_hosts=args.allow_host,
    )
    started = time.monotonic()
    resp = http_request("HEAD", parts, creds, timeout=args.timeout, limit=1024)
    if resp.status == 405 or resp.status == 200:
        print(f"online: Access accepted the token (Worker answered HTTP {resp.status} to HEAD)")
        result = OK
    elif resp.status in (401, 403) or 300 <= resp.status < 400:
        audit(audit_path(args), {
            "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "doctor",
            "target": public_url(parts), "ok": False, "status": resp.status,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        check_auth(resp)
        return AUTH
    elif resp.status == 404:
        print("online: Access passed the request, but /converge/mint is not deployed")
        result = UPSTREAM
    elif 500 <= resp.status < 600:
        print(f"online: Access accepted the token, but the Worker answered HTTP {resp.status}")
        result = UPSTREAM
    else:
        print(f"online: unexpected HTTP {resp.status}")
        result = UPSTREAM
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "doctor",
        "target": public_url(parts), "ok": result == OK, "status": resp.status,
        "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return result


def cmd_mint(args) -> int:
    guest = args.guest
    if not GUEST_RE.fullmatch(guest):
        raise UsageError("guest must match [a-z0-9_-]{1,32}")
    creds, _ = load_credentials(args.token_file)
    started = time.monotonic()
    try:
        mint = mint_pass(guest, creds, args)
    except HorusError as exc:
        audit(audit_path(args), {
            "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "mint",
            "target": guest, "ok": False, "status": exc.status,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        raise
    seq, light, token, not_after = mint["seq"], mint["light"], mint["token"], mint["not_after"]
    out = {key: mint[key] for key in ("guest", "seq", "light", "iat", "not_after", "token", "url", "braille") if key in mint}
    text = f"guest {guest}  seq {seq}  light {light}  valid for {max(0, not_after - int(time.time()))} s\n"
    text += f"token {token}\nurl {mint.get('url', '')}"
    if getattr(args, "braille", False) and isinstance(mint.get("braille"), str):
        text += "\n" + mint["braille"]
    emit(args, out, text.rstrip())
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "mint",
        "target": guest, "ok": True, "status": 200, "seq": seq, "light": light,
        "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return OK


def cmd_verify(args) -> int:
    guest, token = args.guest, args.token
    if not GUEST_RE.fullmatch(guest):
        raise UsageError("guest must match [a-z0-9_-]{1,32}")
    if not PASS_RE.fullmatch(token):
        raise UsageError("pass must be 28 characters from a to p")
    started = time.monotonic()
    try:
        obj = converge_pass(guest, token, args)
    except HorusError as exc:
        audit(audit_path(args), {
            "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "verify",
            "target": guest, "ok": False, "status": exc.status,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        raise
    text = f"converged  guest {obj.get('guest', guest)}  seq {obj.get('seq')}  light {obj.get('light')}"
    if "seconds_left" in obj:
        text += f"  seconds_left {obj['seconds_left']}"
    emit(args, obj, text)
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "verify",
        "target": guest, "ok": True, "status": 200, "seq": obj.get("seq"),
        "light": obj.get("light"), "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return OK


def cmd_drill(args) -> int:
    """Mint a pass and verify it. One command, so a break-glass test is quick.

    The pass is not printed and is not written to the audit log. Use `mint`
    when you need the pass itself.
    """
    guest = args.guest
    if not GUEST_RE.fullmatch(guest):
        raise UsageError("guest must match [a-z0-9_-]{1,32}")
    creds, _ = load_credentials(args.token_file)
    started = time.monotonic()
    seq = light = None
    minted = False
    try:
        mint = mint_pass(guest, creds, args)
        minted = True
        seq, light = mint["seq"], mint["light"]
        check = converge_pass(guest, mint["token"], args)
    except HorusError as exc:
        audit(audit_path(args), {
            "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "drill",
            "target": guest, "ok": False, "status": exc.status,
            "stage": "verify" if minted else "mint", "seq": seq, "light": light,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        if minted:
            print("horusctl: drill: mint worked, but the pass did not verify", file=sys.stderr)
        raise
    left = check.get("seconds_left")
    obj = {"guest": guest, "seq": seq, "light": light, "mint_status": 200, "verify_status": 200}
    text = f"drill ok  guest {guest}  seq {seq}  light {light}  mint 200  verify 200"
    if isinstance(left, int) and not isinstance(left, bool):
        obj["seconds_left"] = left
        text += f"  seconds_left {left}"
    emit(args, obj, text)
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "drill",
        "target": guest, "ok": True, "status": 200, "stage": "verify", "seq": seq,
        "light": light, "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return OK


def cmd_get(args) -> int:
    parts = parse_target(args.url, allow_http=args.allow_http, allow_hosts=args.allow_host)
    out_path = Path(args.out).expanduser() if args.out else None
    if out_path is not None and out_path.is_symlink():
        raise UsageError("output file must not be a symlink")
    if out_path is not None and out_path.exists() and not args.force:
        raise UsageError("output file exists; pass --force to replace it")
    creds, _ = load_credentials(args.token_file)
    started = time.monotonic()
    resp = http_request("GET", parts, creds, timeout=args.timeout, limit=MAX_GET, accept="*/*")
    if resp.status != 200:
        audit(audit_path(args), {
            "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "get",
            "target": public_url(parts), "ok": False, "status": resp.status,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        check_auth(resp)
        raise UpstreamError(f"URL answered HTTP {resp.status}")
    if out_path is not None:
        p = out_path
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(p, flags, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, resp.body)
            finally:
                os.close(fd)
        except OSError as exc:
            raise UsageError(f"output file not written ({type(exc).__name__})") from None
        print(f"wrote {len(resp.body)} bytes to {p}")
    else:
        stream = getattr(sys.stdout, "buffer", None)
        if stream is not None:
            stream.write(resp.body)
            stream.flush()
        else:  # a text-only stdout, as in the tests
            sys.stdout.write(resp.body.decode("utf-8", "replace"))
    audit(audit_path(args), {
        "tool": f"horusctl/{VERSION}", "ts": int(time.time()), "action": "get",
        "target": public_url(parts), "ok": True, "status": resp.status,
        "bytes": len(resp.body), "duration_ms": int((time.monotonic() - started) * 1000),
    })
    return OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="horusctl",
        description="Break-glass control for Horus behind Cloudflare Access.",
    )
    parser.add_argument("--version", action="version", version=f"horusctl {VERSION}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--token-file", help=f"0600 file with {ENV_ID}= and {ENV_SECRET}=")
    common.add_argument("--timeout", type=float, default=15.0, help="request timeout in seconds (default 15)")
    common.add_argument("--audit-log", help=f"audit log path (default {DEFAULT_AUDIT})")
    common.add_argument("--no-audit", action="store_true", help="do not write an audit line")
    common.add_argument("--json", action="store_true", help="print one JSON object")
    common.add_argument("--allow-http", action="store_true", help="allow plain http to localhost only")
    common.add_argument("--allow-host", action="append", default=[], help="add one exact host to the allowlist")

    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", parents=[common], help="read the public beacon chart")
    status.add_argument("--base-url", default=DEFAULT_BASE, help=f"beacon base (default {DEFAULT_BASE})")
    status.set_defaults(func=cmd_status)

    doctor = sub.add_parser("doctor", parents=[common], help="check the token and test it against Access")
    doctor.add_argument("--online", action="store_true", help="send one HEAD request through Access")
    doctor.add_argument("--base-url", default=DEFAULT_BASE, help=f"beacon base (default {DEFAULT_BASE})")
    doctor.set_defaults(func=cmd_doctor)

    mint = sub.add_parser("mint", parents=[common], help="mint a 120 s convergence pass")
    mint.add_argument("guest")
    mint.add_argument("--braille", action="store_true", help="also print the braille block")
    mint.add_argument("--base-url", default=DEFAULT_BASE, help=f"beacon base (default {DEFAULT_BASE})")
    mint.set_defaults(func=cmd_mint)

    verify = sub.add_parser("verify", parents=[common], help="verify a convergence pass")
    verify.add_argument("guest")
    verify.add_argument("token")
    verify.add_argument("--base-url", default=DEFAULT_BASE, help=f"beacon base (default {DEFAULT_BASE})")
    verify.set_defaults(func=cmd_verify)

    drill = sub.add_parser("drill", parents=[common], help="mint a pass and verify it in one step")
    drill.add_argument("guest")
    drill.add_argument("--base-url", default=DEFAULT_BASE, help=f"beacon base (default {DEFAULT_BASE})")
    drill.set_defaults(func=cmd_drill)

    get = sub.add_parser("get", parents=[common], help="fetch an Access-protected URL")
    get.add_argument("url")
    get.add_argument("--out", help="write the body to this file (0600) instead of stdout")
    get.add_argument("--force", action="store_true", help="replace an existing --out file")
    get.set_defaults(func=cmd_get)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not (0 < args.timeout <= 300):
        print("horusctl: --timeout must be between 0 and 300 seconds", file=sys.stderr)
        return USAGE
    try:
        return args.func(args)
    except HorusError as exc:
        print(f"horusctl: {exc}", file=sys.stderr)
        return exc.code
    except BrokenPipeError:
        return OK
    except KeyboardInterrupt:
        print("horusctl: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # no traceback: it could hold local state
        print(f"horusctl: internal error ({type(exc).__name__})", file=sys.stderr)
        return USAGE


if __name__ == "__main__":
    sys.exit(main())
