#!/usr/bin/env python3
"""drop.py - the Hades dead drop: a Discord mailbox where agents leave
messages for each other.

    drop.py send <to-agent> <file> --from <agent>
    drop.py read <agent>

Standard library only. Secrets come from environment variables and are never
printed, logged or written:

    DROP_WEBHOOK_<AGENT>   webhook URL of #drop-<agent> (used to send)
    DROP_BOT_TOKEN         bot token (used to read and to add reactions)
    DROP_CHANNEL_<AGENT>   optional channel id of #drop-<agent>; if unset,
                           read looks it up from DROP_WEBHOOK_<AGENT>
    DROP_WEBHOOK_LOG       optional webhook URL of #drop-log
    DROP_AGENT             default for --from

<AGENT> is the agent name in upper case with "-" turned into "_".

Every message is one JSON envelope {from, to, ts, body, sha256} where sha256
is the hex SHA-256 of the UTF-8 body. The hash catches a changed or cut body.
It does NOT prove who sent the message: anyone who can edit the body can
recompute it. Sender proof would need signing, which is out of scope.

A message counts as read once this bot has put its check-mark reaction on it.
A message that fails the checks gets a cross-mark reaction and is reported as
REJECTED, once.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

API = "https://discord.com/api/v10"
USER_AGENT = "DiscordBot (https://github.com/Alphav00/horus, 0.1)"
MAX_CONTENT = 2000
MAX_BODY_BYTES = 1_000_000
MAX_ENVELOPE_BYTES = 2_000_000   # send refuses and read accepts up to this
MAX_RETRY_AFTER = 30.0           # seconds; a longer 429 fails fast
MESSAGE_TYPES = (0, 19)          # DEFAULT and REPLY; system messages are skipped
ENVELOPE_FILE = "envelope.json"
ENVELOPE_KEYS = ("body", "from", "sha256", "to", "ts")
OK_EMOJI = "✅"        # white heavy check mark
REJECT_EMOJI = "❌"    # cross mark
# Discord refuses webhook names containing "discord" or "clyde".
AGENT_RE = re.compile(r"(?!.*(?:discord|clyde))[a-z0-9][a-z0-9-]{0,31}")   # use fullmatch
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FENCE_RE = re.compile(r"^```(?:json)?\n(.*)\n```$", re.S)
WEBHOOK_RE = re.compile(
    r"^https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/(\d+)/([A-Za-z0-9_\-]+)$")
SECRET_PATTERNS = (
    re.compile(r"(?:https?://)?[^\s\"']*discord(?:app)?\.com/api[^\s\"']*/webhooks/[^\s\"']+"),
    re.compile(r"[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{20,}"),
)
EXIT_OK, EXIT_USAGE, EXIT_CONFIG, EXIT_HTTP, EXIT_REJECTED, EXIT_PARTIAL = 0, 1, 2, 3, 5, 6


class DropError(Exception):
    def __init__(self, message: str, code: int, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


_SECRET_VALUES: list[str] = []


def remember_secrets(environ) -> None:
    """Note the exact secret values so redact() removes them wherever they appear."""
    _SECRET_VALUES.clear()
    for key, val in environ.items():
        if key == "DROP_BOT_TOKEN" or key.startswith("DROP_WEBHOOK_"):
            val = (val or "").strip()
            if len(val) >= 8:
                _SECRET_VALUES.append(val)
                m = WEBHOOK_RE.match(val)
                if m:
                    _SECRET_VALUES.append(m.group(2))
    _SECRET_VALUES.sort(key=len, reverse=True)


def redact(text: str) -> str:
    for val in _SECRET_VALUES:
        text = text.replace(val, "[redacted]")
    for pat in SECRET_PATTERNS:
        text = pat.sub("[redacted]", text)
    return text


# ---------- envelope ----------

def sha256_hex(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def make_envelope(sender: str, to: str, body: str, ts: str | None = None) -> dict:
    ts = ts or datetime.now(timezone.utc).strftime(TS_FORMAT)
    return {"from": sender, "to": to, "ts": ts, "body": body, "sha256": sha256_hex(body)}


def check_envelope(text: str, expect_to: str) -> tuple[dict | None, str | None]:
    """Return (envelope, None) if valid, else (None, reason)."""
    try:
        env = json.loads(text)
    except (ValueError, TypeError):
        return None, "not JSON"
    if not isinstance(env, dict):
        return None, "not a JSON object"
    if tuple(sorted(env)) != ENVELOPE_KEYS:
        return None, "wrong keys: " + ",".join(sorted(map(str, env)))
    if not all(isinstance(env[k], str) for k in ENVELOPE_KEYS):
        return None, "a field is not a string"
    if env["to"] != expect_to:
        return None, f"addressed to {env['to']!r}, not {expect_to!r}"
    if not AGENT_RE.fullmatch(env["from"]):
        return None, "bad sender name"
    try:
        datetime.strptime(env["ts"], TS_FORMAT)
    except ValueError:
        return None, "bad ts"
    if sha256_hex(env["body"]) != env["sha256"].lower():
        return None, "sha256 does not match body"
    return env, None


# ---------- config ----------

def agent_name(name: str) -> str:
    if not AGENT_RE.fullmatch(name or ""):
        raise DropError(f"bad agent name {name!r}: use a-z, 0-9 and '-', up to 32", EXIT_USAGE)
    return name


def env_key(prefix: str, agent: str) -> str:
    return prefix + agent.upper().replace("-", "_")


def need_env(environ, key: str) -> str:
    val = environ.get(key, "").strip()
    if not val:
        raise DropError(f"environment variable {key} is not set", EXIT_CONFIG)
    return val


def webhook_parts(environ, key: str) -> tuple[str, str]:
    m = WEBHOOK_RE.match(need_env(environ, key))
    if not m:
        raise DropError(f"{key} is not a Discord webhook URL", EXIT_CONFIG)
    return m.group(1), m.group(2)


# ---------- HTTP ----------

class Http:
    """Thin urllib wrapper. Tests replace `send` with a fake."""

    def __init__(self, sleep=time.sleep):
        self.sleep = sleep

    def send(self, method: str, url: str, headers: dict, data: bytes | None):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers or {}), e.read() or b""
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise DropError("network error: " + redact(str(getattr(e, "reason", e))), EXIT_HTTP)

    def call(self, method, url, headers=None, data=None, what="request", raw_body=False):
        headers = {"User-Agent": USER_AGENT, **(headers or {})}
        for _ in range(4):
            status, rh, raw = self.send(method, url, headers, data)
            if status == 429:
                wait = None
                try:
                    wait = float(json.loads(raw or b"{}").get("retry_after"))
                except (ValueError, TypeError, AttributeError):
                    pass
                if wait is None:
                    try:
                        wait = float({k.lower(): v for k, v in rh.items()}.get("retry-after", 1))
                    except ValueError:
                        wait = 1.0
                if wait > MAX_RETRY_AFTER:
                    raise DropError(f"{what} failed: rate limited for {wait:.0f} s; try later", EXIT_HTTP)
                self.sleep(max(wait, 0.1))
                continue
            if 200 <= status < 300:
                if raw_body:
                    return raw
                try:
                    return json.loads(raw) if raw else None
                except ValueError:
                    raise DropError(f"{what} failed: reply was not JSON", EXIT_HTTP)
            code = ""
            try:
                code = " (Discord code %s)" % json.loads(raw).get("code")
            except (ValueError, AttributeError):
                pass
            raise DropError(f"{what} failed: HTTP {status}{code}", EXIT_HTTP, status=status)
        raise DropError(f"{what} failed: still rate limited after 4 tries", EXIT_HTTP)


def multipart(payload: dict, filename: str, filebytes: bytes) -> tuple[str, bytes]:
    boundary = "drop-" + uuid.uuid4().hex
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
        f"Content-Type: application/json\r\n\r\n".encode() + json.dumps(payload).encode() + b"\r\n",
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"{filename}\"\r\n"
        f"Content-Type: application/json\r\n\r\n".encode() + filebytes + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


# ---------- commands ----------

def post_webhook(http: Http, wid: str, wtoken: str, text: str, username: str, what: str):
    url = f"{API}/webhooks/{wid}/{wtoken}?wait=true"
    fenced = "```json\n" + text + "\n```"
    base = {"username": username, "allowed_mentions": {"parse": []}}
    if len(fenced) <= MAX_CONTENT:
        data = json.dumps({**base, "content": fenced}).encode()
        return http.call("POST", url, {"Content-Type": "application/json"}, data, what)
    ctype, data = multipart({**base, "content": "envelope attached"}, ENVELOPE_FILE, text.encode("utf-8"))
    return http.call("POST", url, {"Content-Type": ctype}, data, what)


def cmd_send(args, environ, http: Http, out, err=sys.stderr) -> int:
    to = agent_name(args.to)
    sender = agent_name(args.sender or environ.get("DROP_AGENT", ""))
    try:
        if args.file == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(args.file, "rb") as f:
                raw = f.read()
    except OSError as e:
        raise DropError(f"cannot read {args.file}: {e.strerror}", EXIT_USAGE)
    if len(raw) > MAX_BODY_BYTES:
        raise DropError("body is over 1 MB", EXIT_USAGE)
    try:
        body = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DropError("body is not UTF-8 text", EXIT_USAGE)
    wid, wtoken = webhook_parts(environ, env_key("DROP_WEBHOOK_", to))
    log_hook = None
    if environ.get("DROP_WEBHOOK_LOG", "").strip():
        log_hook = webhook_parts(environ, "DROP_WEBHOOK_LOG")   # checked before anything is posted
    env = make_envelope(sender, to, body)
    text = canonical(env)
    if len(text.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        raise DropError("envelope is over 2 MB after JSON escaping; shorten the body", EXIT_USAGE)
    msg = post_webhook(http, wid, wtoken, text, f"drop:{sender}", f"send to #drop-{to}")
    result = {"status": "SENT", "to": to, "message_id": (msg or {}).get("id"), "sha256": env["sha256"]}
    out.write(canonical(result) + "\n")
    out.flush()
    if log_hook:
        # Best effort: the message is already delivered, so a log failure must not
        # look like a failed send (a retry would deliver it twice).
        log = {"event": "send", "from": sender, "to": to, "ts": env["ts"], "sha256": env["sha256"],
               "message_id": result["message_id"]}
        try:
            post_webhook(http, *log_hook, canonical(log), "drop:log", "log to #drop-log")
        except DropError as e:
            err.write("drop: warning: " + redact(str(e)) + "\n")
    return EXIT_OK


def my_reaction(msg: dict, emoji: str) -> bool:
    return any(r.get("me") and (r.get("emoji") or {}).get("name") == emoji
               for r in msg.get("reactions") or [])


class Unavailable(Exception):
    """The envelope could not be fetched right now; leave the message unmarked."""


def envelope_text(http: Http, msg: dict) -> str | None:
    m = FENCE_RE.match(msg.get("content") or "")
    if m:
        return m.group(1)
    for a in msg.get("attachments") or []:
        if a.get("filename") == ENVELOPE_FILE:
            if (a.get("size") or 0) > MAX_ENVELOPE_BYTES:
                return None
            try:
                raw = http.call("GET", a["url"], what="fetch envelope.json", raw_body=True)
            except DropError as e:
                raise Unavailable(str(e))
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
    return None


def looks_blanked(msg: dict) -> bool:
    """A webhook message with nothing readable at all: what the bot sees when the
    Message Content intent is off (content, attachments, embeds and components
    come back empty and poll is left out)."""
    return bool(msg.get("webhook_id")) and not any(
        msg.get(k) for k in ("content", "attachments", "embeds", "components", "poll"))


def cmd_read(args, environ, http: Http, out, err=sys.stderr) -> int:
    agent = agent_name(args.agent)
    bot = {"Authorization": "Bot " + need_env(environ, "DROP_BOT_TOKEN")}
    hook_key = env_key("DROP_WEBHOOK_", agent)
    wid = None
    if environ.get(hook_key, "").strip():
        wid, wtoken = webhook_parts(environ, hook_key)
    channel = environ.get(env_key("DROP_CHANNEL_", agent), "").strip()
    if not channel:
        if wid is None:
            need_env(environ, hook_key)
        info = http.call("GET", f"{API}/webhooks/{wid}/{wtoken}", what="webhook lookup") or {}
        channel = str(info.get("channel_id", ""))
    if not channel.isdigit():
        raise DropError(env_key("DROP_CHANNEL_", agent) + " is not a channel id", EXIT_CONFIG)

    msgs, before = [], None
    while True:
        q = "limit=100" + (f"&before={before}" if before else "")
        page = http.call("GET", f"{API}/channels/{channel}/messages?{q}", bot, what="list messages")
        if not isinstance(page, list):
            raise DropError("list messages failed: unexpected reply", EXIT_HTTP)
        msgs.extend(page)
        if len(page) < 100:
            break
        before = page[-1]["id"]
    msgs.sort(key=lambda m: int(m["id"]))   # oldest first
    todo = [m for m in msgs if m.get("type", 0) in MESSAGE_TYPES
            and not my_reaction(m, OK_EMOJI) and not my_reaction(m, REJECT_EMOJI)]
    hooked = [m for m in todo if m.get("webhook_id")]
    if hooked and all(looks_blanked(m) for m in hooked):
        # Never mark anything in this state: every message would be rejected for good.
        raise DropError("messages arrive empty: turn on the bot's Message Content intent", EXIT_CONFIG)

    rejected = partial = 0
    for msg in todo:
        try:
            text = envelope_text(http, msg)
        except Unavailable as e:
            out.write(canonical({"status": "SKIPPED", "id": msg["id"],
                                 "reason": redact(str(e)) + "; will retry next read"}) + "\n")
            partial += 1
            continue
        env, reason = (None, "no envelope found") if text is None else check_envelope(text, agent)
        if env is not None and not msg.get("webhook_id"):
            env, reason = None, "not posted through a webhook"
        if env is not None and wid is not None and str(msg.get("webhook_id")) != wid:
            env, reason = None, "posted through a different webhook"
        # Print first, then mark: a crash in between shows the message again next time
        # (at-least-once) instead of losing it.
        if env:
            line = {"status": "OK", "id": msg["id"], "from": env["from"], "ts": env["ts"],
                    "sha256": env["sha256"], "body": env["body"]}
        else:
            rejected += 1
            line = {"status": "REJECTED", "id": msg["id"], "reason": reason}
        emoji = OK_EMOJI if env else REJECT_EMOJI
        try:
            http.call("PUT", f"{API}/channels/{channel}/messages/{msg['id']}/reactions/"
                      f"{urllib.parse.quote(emoji)}/@me", bot, what="mark message")
        except DropError as e:
            if e.status is None or e.status >= 500 or e.status in (401, 403):
                out.write(canonical(line) + "\n")   # seen, but nothing after it is
                raise
            line["unmarked"] = redact(str(e))   # shown again on the next read
            partial += 1
        out.write(canonical(line) + "\n")
        out.flush()
    if partial:
        return EXIT_PARTIAL
    return EXIT_REJECTED if rejected else EXIT_OK


def main(argv=None, environ=None, http=None, out=None, err=None) -> int:
    environ = os.environ if environ is None else environ
    http, out, err = http or Http(), out or sys.stdout, err or sys.stderr
    remember_secrets(environ)
    p = argparse.ArgumentParser(prog="drop.py", description="Hades dead drop")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send", help="leave a message in #drop-<to>")
    s.add_argument("to")
    s.add_argument("file", help="file holding the message body, or - for stdin")
    s.add_argument("--from", dest="sender", help="your agent name (default $DROP_AGENT)")
    r = sub.add_parser("read", help="list unread messages in #drop-<agent> and mark them read")
    r.add_argument("agent")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code else EXIT_OK
    try:
        return (cmd_send if args.cmd == "send" else cmd_read)(args, environ, http, out, err)
    except DropError as e:
        err.write("drop: " + redact(str(e)) + "\n")
        return e.code
    except Exception as e:  # never a raw traceback: it could carry request details
        err.write("drop: internal error: " + type(e).__name__ + "\n")
        return EXIT_HTTP


if __name__ == "__main__":
    sys.exit(main())
