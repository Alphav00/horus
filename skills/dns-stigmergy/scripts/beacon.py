#!/usr/bin/env python3
"""Parse, check and verify a signed DNS TXT beacon.

The record is a single TXT string:

    v=h3; seq=1381; exp=1797164136; light=GpFl3W; period=120s;
    range=read; use=landfall; map=lat/01; h=<base64url>; sig=<base64url>

`parse` turns it into JSON. `check` adds the time, light, range, use, map and
period checks. `verify` checks the Ed25519 signature over the canonical string
of the fields before `sig`, in record order, joined by `;` with no spaces.

Exit codes: 0 pass, 1 a rejected record, 2 a usage error.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ALLOWED_LIGHTS = {"GpFl3W", "IsoW", "VQ", "OcW", "FR"}
SAFE_LIGHTS = {"GpFl3W", "IsoW", "VQ", "OcW"}
RANGES = {"read", "node", "mesh", "18M"}
USES = {"landfall", "datum", "leading", "sector", "relay", "danger", "gate"}
MAP_ID = "lat/01"
REQUIRED = ("v", "seq", "exp", "light", "period", "range", "use", "map", "h", "sig")
HASH_RE = re.compile(r"^(?:[A-Za-z0-9_-]{12}|[A-Za-z0-9_-]{22})$")
PERIOD_RE = re.compile(r"^([1-9][0-9]*)s$")
B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class BeaconError(Exception):
    """A record or a check failed."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def b64u_decode(text: str) -> bytes:
    text = text.strip()
    if not text or not B64U_RE.fullmatch(text):
        raise BeaconError("BAD_BASE64", "not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # noqa: BLE001 - the decoder has several failure modes
        raise BeaconError("BAD_BASE64", "not base64url") from exc


def parse(record: str) -> dict:
    """Parse the record. Raise BeaconError when a required field is missing or malformed."""
    if not isinstance(record, str) or not record.strip():
        raise BeaconError("BAD_RECORD", "empty record")

    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in record.split(";"):
        part = raw.strip()
        if not part:
            continue
        if "=" not in part:
            raise BeaconError("BAD_RECORD", f"field without '=': {part[:32]}")
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise BeaconError("BAD_RECORD", "empty field name")
        if key in seen:
            raise BeaconError("BAD_RECORD", f"duplicate field: {key}")
        seen.add(key)
        pairs.append((key, value))

    fields = dict(pairs)
    missing = [name for name in REQUIRED if name not in fields]
    if missing:
        raise BeaconError("BAD_RECORD", "missing: " + ", ".join(missing))
    if pairs[-1][0] != "sig":
        raise BeaconError("BAD_RECORD", "sig must be the last field")
    if not fields["sig"]:
        raise BeaconError("BAD_RECORD", "empty sig")

    canonical = ";".join(f"{key}={value}" for key, value in pairs if key != "sig")
    return {
        "ok": True,
        "fields": fields,
        "canonical": canonical,
        "h": fields["h"],
        "sig": fields["sig"],
    }


def check(record: str, now: int | None = None) -> dict:
    """Check the record at [now] (Unix seconds). Return a result with an action."""
    parsed = parse(record)
    fields = parsed["fields"]
    current = int(time.time()) if now is None else int(now)
    checks: list[dict] = []
    first_failure: str | None = None

    def add(name: str, ok: bool, detail: str) -> bool:
        nonlocal first_failure
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok and first_failure is None:
            first_failure = name
        return bool(ok)

    add("version", fields["v"] == "h3", f"v={fields['v']}")

    seq_valid = True
    try:
        seq_valid = int(fields["seq"]) >= 1
    except ValueError:
        seq_valid = False
    add("sequence", seq_valid, f"seq={fields['seq']}")

    exp_valid = True
    exp_ok = False
    try:
        exp = int(fields["exp"])
        exp_ok = current < exp
    except ValueError:
        exp_valid = False
    add("freshness", exp_valid and exp_ok, f"now={current} exp={fields['exp']}")

    period_match = PERIOD_RE.fullmatch(fields["period"])
    period_ok = bool(period_match) and 1 <= int(period_match.group(1)) <= 3600
    add("period", period_ok, f"period={fields['period']}")

    light = fields["light"]
    add("light_known", light in ALLOWED_LIGHTS, f"light={light}")
    add("light_safe", light in SAFE_LIGHTS, f"light={light}")

    add("range", fields["range"] in RANGES, f"range={fields['range']}")
    add("use", fields["use"] in USES, f"use={fields['use']}")
    add("map", fields["map"] == MAP_ID, f"map={fields['map']}")
    add("hash", bool(HASH_RE.fullmatch(fields["h"])), f"h length={len(fields['h'])}")

    ok = all(item["ok"] for item in checks)
    action = "PROCEED"
    reason = ""
    if not ok:
        if fields["v"] != "h3":
            action, reason = "REJECT_UNVERIFIED", "BAD_VERSION"
        elif not exp_valid:
            action, reason = "REJECT_UNVERIFIED", "BAD_EXPIRY"
        elif not exp_ok:
            action, reason = "ABORT_STALE", "EXPIRED"
        elif light == "FR":
            action, reason = "HEAVE_TO", "FIXED_RED"
        elif light not in ALLOWED_LIGHTS:
            action, reason = "REJECT_UNVERIFIED", "UNKNOWN_LIGHT"
        elif not period_ok:
            action, reason = "REJECT_UNVERIFIED", "BAD_PERIOD"
        elif not seq_valid:
            action, reason = "REJECT_UNVERIFIED", "BAD_SEQUENCE"
        elif not (fields["range"] in RANGES and fields["use"] in USES and fields["map"] == MAP_ID):
            action, reason = "OUT_OF_RANGE", "OUT_OF_RANGE"
        elif not HASH_RE.fullmatch(fields["h"]):
            action, reason = "REJECT_UNVERIFIED", "BAD_HASH"
        else:
            action, reason = "REJECT_UNVERIFIED", "FAILED_CHECK"

    return {
        "ok": ok,
        "action": action,
        "reason": reason,
        "checks": checks,
        "fields": fields,
        "canonical": parsed["canonical"],
    }


def verify(record: str, public_key_b64u: str) -> dict:
    """Check the Ed25519 signature over the canonical string."""
    parsed = parse(record)
    public_key = b64u_decode(public_key_b64u)
    signature = b64u_decode(parsed["sig"])
    if len(public_key) != 32:
        raise BeaconError("BAD_PUBLIC_KEY", "public key must be 32 bytes")
    if len(signature) != 64:
        raise BeaconError("BAD_SIGNATURE", "signature must be 64 bytes")
    message = parsed["canonical"].encode("utf-8")

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        pass
    else:
        key = Ed25519PublicKey.from_public_bytes(public_key)
        try:
            key.verify(signature, message)
        except InvalidSignature as exc:
            raise BeaconError("BAD_SIGNATURE", "signature does not verify") from exc
        return {"ok": True, "verifier": "cryptography", "canonical": parsed["canonical"]}

    openssl = shutil.which("openssl")
    if not openssl:
        raise BeaconError("NO_VERIFIER", "install cryptography or openssl")
    with tempfile.TemporaryDirectory(prefix="beacon-") as tmp:
        folder = Path(tmp)
        key_path = folder / "key.pem"
        message_path = folder / "message.bin"
        signature_path = folder / "signature.bin"
        pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.encodebytes(SPKI_PREFIX + public_key).decode("ascii").strip()
            + "\n-----END PUBLIC KEY-----\n"
        )
        key_path.write_text(pem, encoding="ascii")
        message_path.write_bytes(message)
        signature_path.write_bytes(signature)
        proc = subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(key_path),
                "-rawin",
                "-in",
                str(message_path),
                "-sigfile",
                str(signature_path),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return {"ok": True, "verifier": "openssl", "canonical": parsed["canonical"]}
        detail = (proc.stderr or proc.stdout or "signature does not verify").strip()[:200]
        raise BeaconError("BAD_SIGNATURE", detail)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse, check and verify a DNS TXT beacon.")
    sub = parser.add_subparsers(dest="command", required=True)

    parse_cmd = sub.add_parser("parse", help="parse a record")
    parse_cmd.add_argument("record")

    check_cmd = sub.add_parser("check", help="parse and check a record")
    check_cmd.add_argument("record")
    check_cmd.add_argument("--now", type=int, default=None, help="Unix seconds; default is the clock")

    verify_cmd = sub.add_parser("verify", help="verify the Ed25519 signature")
    verify_cmd.add_argument("record")
    verify_cmd.add_argument("--public-key", required=True, help="32 raw bytes, base64url")

    args = parser.parse_args(argv)
    try:
        if args.command == "parse":
            result = parse(args.record)
        elif args.command == "check":
            result = check(args.record, args.now)
        else:
            result = verify(args.record, args.public_key)
    except BeaconError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "detail": exc.detail}, indent=2, sort_keys=True))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
