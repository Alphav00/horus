#!/usr/bin/env python3
"""Verify the Horus beacon end to end and fail closed.

    verify.py live   [--name _horus.pathofphi.com] [--now N]
    verify.py record "<TXT>" --chart FILE --chart-sig FILE [--now N]
    verify.py record "<TXT>" --record-only [--now N]

Checks, in order, stopping at the first failure:
  1. DoH answer (live only): one TXT string, Status 0.
  2. Record grammar: v,seq,exp,light,period,range,use,map,h,sig in that order,
     joined by "; ", no duplicates, nothing after sig.
  3. Values: v=h3, seq>=1, period 1..3600s, light known, range and use
     allowlisted, map=lat/01, h 22 base64url chars.
  4. Ed25519 over the exact bytes before "; sig=" (the signer's rule), under a
     pinned key. The key is never read from the record or the chart.
  5. Live: now < exp (else ABORT_STALE), light != FR (else HEAVE_TO). This runs
     after the signature so a forged FR reads REJECT_UNVERIFIED.
  6. Chart: base64url(SHA-256(chart bytes)[:16]) == h, chart signature
     verifies under a pinned key, chart fields bind to the record.

Prints one JSON object (sorted keys). Exit 0 only when action is PROCEED or
RECORD_OK; 1 for any failure word; 2 for a usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

# Pinned chart/beacon keys (32 raw bytes, base64url). Source: horus.contract/v1 keys.chart.
PINNED_KEYS = {
    "k1": "Tn7w4tMXqhckbiOp3zi24sXqwgK9lWunXQJcnJLNeAc",
    "k2": "Eu5UsiCbc6CWQ1u9qburyiv4fRMsravcrBqazfy1J08",
}
ORDER = ("v", "seq", "exp", "light", "period", "range", "use", "map", "h", "sig")
LIGHTS = {"GpFl3W": "PROCEED", "IsoW": "PROCEED", "VQ": "PROCEED", "OcW": "PROCEED", "FR": "HEAVE_TO"}
RANGES = {"read", "node", "mesh", "18M"}
USES = {"landfall", "datum", "leading", "sector", "relay", "danger", "gate"}
MAP_ID = "lat/01"
DOH = "https://cloudflare-dns.com/dns-query"
ORIGIN = "https://horus.pathofphi.com"
B64U = re.compile(r"^[A-Za-z0-9_-]+$")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Stop(Exception):
    def __init__(self, word: str, reason: str) -> None:
        super().__init__(reason)
        self.word, self.reason = word, reason


def b64u_decode(text: str) -> bytes:
    if not text or not B64U.fullmatch(text):
        raise Stop("REJECT_UNVERIFIED", "not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse(txt: str) -> tuple[dict, bytes]:
    body, sep, sig = txt.rpartition("; sig=")
    if not sep or ";" in sig or " " in sig:
        raise Stop("REJECT_UNVERIFIED", "sig must be the last field")
    parts = txt.split("; ")
    names = [p.partition("=")[0] for p in parts]
    if tuple(names) != ORDER:
        raise Stop("REJECT_UNVERIFIED", f"fields must be {','.join(ORDER)} in order")
    fields = {k: v for k, _, v in (p.partition("=") for p in parts)}
    if any(not v for v in fields.values()):
        raise Stop("REJECT_UNVERIFIED", "empty field")
    return fields, body.encode("ascii", errors="strict")


def check_values(f: dict, now: int) -> None:
    if f["v"] != "h3":
        raise Stop("REJECT_UNVERIFIED", "v must be h3")
    if not f["seq"].isdigit() or int(f["seq"]) < 1:
        raise Stop("REJECT_UNVERIFIED", "seq must be an integer >= 1")
    if not f["exp"].isdigit():
        raise Stop("REJECT_UNVERIFIED", "exp must be Unix seconds")
    m = re.fullmatch(r"([1-9][0-9]*)s", f["period"])
    if not m or not 1 <= int(m.group(1)) <= 3600:
        raise Stop("REJECT_UNVERIFIED", "period must be 1..3600s")
    if f["light"] not in LIGHTS:
        raise Stop("REJECT_UNVERIFIED", f"unknown light {f['light']!r}")
    if f["range"] not in RANGES:
        raise Stop("OUT_OF_RANGE", f"range {f['range']!r} not allowlisted")
    if f["use"] not in USES:
        raise Stop("OUT_OF_RANGE", f"use {f['use']!r} not allowlisted")
    if f["map"] != MAP_ID:
        raise Stop("OUT_OF_RANGE", "map must be " + MAP_ID)
    if not B64U.fullmatch(f["h"]) or len(f["h"]) != 22:
        raise Stop("REJECT_UNVERIFIED", "h must be 22 base64url chars")


def check_live(f: dict, now: int) -> None:
    """Run after the signature, so a forged FR reads REJECT_UNVERIFIED (spec v0.7 fail order)."""
    if now >= int(f["exp"]):
        raise Stop("ABORT_STALE", "record expired")
    if LIGHTS[f["light"]] == "HEAVE_TO":
        raise Stop("HEAVE_TO", "fixed red light")


def ed25519_ok(pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        openssl = shutil.which("openssl")
        if not openssl:
            raise Stop("HEAVE_TO", "no Ed25519 verifier (install cryptography or openssl)")
        with tempfile.TemporaryDirectory(prefix="bv-") as tmp:
            d = Path(tmp)
            pem = base64.encodebytes(SPKI_PREFIX + pub).decode("ascii").strip()
            (d / "k.pem").write_text(f"-----BEGIN PUBLIC KEY-----\n{pem}\n-----END PUBLIC KEY-----\n")
            (d / "m").write_bytes(msg)
            (d / "s").write_bytes(sig)
            r = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(d / "k.pem"),
                                "-rawin", "-in", str(d / "m"), "-sigfile", str(d / "s")],
                               capture_output=True)
            return r.returncode == 0
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def verify_sig(sig_b64u: str, msg: bytes, keys: dict) -> str:
    sig = b64u_decode(sig_b64u)
    if len(sig) != 64:
        raise Stop("REJECT_UNVERIFIED", "signature must be 64 bytes")
    for kid, pub in keys.items():
        raw = b64u_decode(pub)
        if len(raw) != 32:
            raise Stop("HEAVE_TO", f"pinned key {kid} is not 32 bytes")
        if ed25519_ok(raw, sig, msg):
            return kid
    raise Stop("REJECT_UNVERIFIED", "signature does not verify under any pinned key")


def check_chart(f: dict, chart: bytes, chart_sig: str, keys: dict) -> str:
    if b64u(hashlib.sha256(chart).digest()[:16]) != f["h"]:
        raise Stop("REJECT_UNVERIFIED", "chart hash does not match h")
    kid = verify_sig(chart_sig.strip(), chart, keys)
    try:
        doc = json.loads(chart.decode("utf-8"))
        ch, gate = doc["character"], doc["gate"]
        pairs = [("seq", gate["seq"]), ("exp", gate["exp"]), ("light", ch["light"]),
                 ("period", f"{ch['period_s']}s"), ("range", ch["range"]),
                 ("use", ch["use"]), ("map", ch["map"])]
    except (ValueError, KeyError, TypeError) as exc:
        raise Stop("REJECT_UNVERIFIED", f"chart shape: {type(exc).__name__}") from exc
    for name, value in pairs:
        if str(value) != f[name]:
            raise Stop("REJECT_UNVERIFIED", f"chart {name} does not bind to record")
    return kid


def http_get(url: str, accept: str | None = None, timeout: float = 8.0) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise Stop("HEAVE_TO", f"HTTP {resp.status} from {urllib.parse.urlsplit(url).netloc}")
            return resp.read(65536)
    except Stop:
        raise
    except Exception as exc:  # noqa: BLE001 - any transport failure is a stop
        raise Stop("HEAVE_TO", f"fetch failed: {type(exc).__name__}") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect is a stop
        raise Stop("OUT_OF_RANGE", "redirect refused")


def doh_txt(name: str) -> tuple[str, bool]:
    raw = http_get(f"{DOH}?name={urllib.parse.quote(name)}&type=TXT", "application/dns-json")
    try:
        doc = json.loads(raw)
        answers = [a["data"] for a in doc.get("Answer", []) if a.get("type") == 16]
    except (ValueError, KeyError, TypeError) as exc:
        raise Stop("HEAVE_TO", "DoH answer is not JSON") from exc
    if doc.get("Status") != 0 or len(answers) != 1:
        raise Stop("HEAVE_TO", f"DoH Status {doc.get('Status')} with {len(answers)} TXT answers")
    txt = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', answers[0])) or answers[0]
    return txt, bool(doc.get("AD"))


def run(txt: str, now: int, keys: dict, chart: bytes | None, chart_sig: str | None,
        record_only: bool, fetch_chart: bool) -> dict:
    out: dict = {"ok": False, "action": "HEAVE_TO", "checks": []}
    try:
        f, signed = parse(txt)
        out["checks"].append("grammar")
        out.update(seq=int(f["seq"]), light=f["light"], range=f["range"], use=f["use"])
        check_values(f, now)
        out["checks"].append("values")
        out["record_key"] = verify_sig(f["sig"], signed, keys)
        out["checks"].append("record_sig")
        check_live(f, now)
        out["checks"].append("live")
        if record_only:
            out.update(ok=True, action="RECORD_OK", reason="record verified; chart not checked, not a go")
            return out
        if chart is None and fetch_chart:
            chart = http_get(f"{ORIGIN}/.well-known/horus/{f['seq']}.json")
            chart_sig = http_get(f"{ORIGIN}/.well-known/horus/{f['seq']}.json.sig").decode("ascii", "replace")
        if chart is None or chart_sig is None:
            raise Stop("HEAVE_TO", "chart not checked")
        out["chart_key"] = check_chart(f, chart, chart_sig, keys)
        out["checks"].append("chart")
        out.update(ok=True, action="PROCEED", reason="all checks pass")
    except Stop as stop:
        out.update(action=stop.word, reason=stop.reason)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    live = sub.add_parser("live")
    live.add_argument("--name", default="_horus.pathofphi.com")
    rec = sub.add_parser("record")
    rec.add_argument("txt")
    rec.add_argument("--chart", type=Path)
    rec.add_argument("--chart-sig", type=Path)
    rec.add_argument("--record-only", action="store_true")
    for p in (live, rec):
        p.add_argument("--now", type=int, default=None)
        p.add_argument("--key", action="append", default=None, metavar="ID=B64U",
                       help="override pinned keys (tests only)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    keys = dict(PINNED_KEYS)
    if args.key:
        keys = dict(k.split("=", 1) for k in args.key)
    now = int(time.time()) if args.now is None else args.now
    if args.cmd == "live":
        try:
            txt, ad = doh_txt(args.name)
        except Stop as stop:
            print(json.dumps({"ok": False, "action": stop.word, "reason": stop.reason, "checks": []}, sort_keys=True))
            return 1
        result = run(txt, now, keys, None, None, False, True)
        result["dnssec_ad"] = ad
    else:
        if args.record_only and (args.chart or args.chart_sig):
            print("--record-only takes no chart", file=sys.stderr)
            return 2
        chart = args.chart.read_bytes() if args.chart else None
        sig = args.chart_sig.read_text(encoding="ascii") if args.chart_sig else None
        result = run(args.txt, now, keys, chart, sig, args.record_only, False)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
