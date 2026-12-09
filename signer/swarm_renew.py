#!/usr/bin/env python3
"""swarm_renew.py: SW-2 / G4-min renewal of _swarm.pathofphi.com (spec v0.7 section 0.3).

Each run is one tick; a systemd timer runs it every 120 s. A tick publishes only when a
renewal is due: the record is one beat (1800 s) old, already expired, or its beacon lags
the live _horus seq by more than MAX_BEACON_LAG. A renewal keeps the light and the task,
sets exp = now + 3600 and beacon = the live _horus seq, and bumps seq by one.

Hard limits:
- G4-min renews STANDBY only (task=none, h = hash of "[]"). A record with a board is HELD.
- An FR (kill) record is never renewed: renewals stop and the record goes stale on purpose.
- The light is never changed here. Never DELETE. One writer (shared flock with swarm_patch.py).
- Live writes need --preapproved; --non-interactive without it fails closed (same as the signer).
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import horus_signer as hs  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import load_pem_private_key  # noqa: E402

NAME = "_swarm.pathofphi.com"
TTL = 120
MAXB = 220
BEAT_S = 1800
LIFE_S = 3600
TICK_SLACK_S = 10
MAX_BEACON_LAG = 3                      # beats; Chi, 2026-12-09 (spec v0.7 section 0)
EMPTY_H = "T1PNoYwrqgwDVLtfmj7L5Q"      # first 16 bytes of sha256(b"[]"), base64url
SWARM_PUB_B64U = "TfLuknsNIGsNaXCsBW97pirU7P7k4N-tv1nZGlPW_dg"   # spec section 0, public
LIGHTS = ("GpFl3W", "IsoW", "VQ", "OcW", "FR")
LOCK = "/run/lock/horus-swarm.lock"
RECORD = re.compile(
    r"^v=sw1; seq=(?P<seq>[1-9][0-9]*); exp=(?P<exp>[0-9]{10}); light=(?P<light>GpFl3W|IsoW|VQ|OcW|FR); "
    r"beacon=(?P<beacon>[1-9][0-9]*); task=(?P<task>none|b[0-9]{1,6}); h=(?P<h>[A-Za-z0-9_-]{22}); "
    r"sig=(?P<sig>[A-Za-z0-9_-]{86})$")


class Held(Exception):
    """A tick that must not write. The reason is logged; nothing is published."""


def swarm_pubkey():
    return Ed25519PublicKey.from_public_bytes(hs.b64u_decode(SWARM_PUB_B64U))


def parse_record(txt, pubkey):
    """Return the record's fields, or raise Held if it is malformed or its signature is bad."""
    m = RECORD.match(txt or "")
    if not m:
        raise Held("current _swarm record is malformed")
    if not hs.verify_txt(txt, [pubkey]):
        raise Held("current _swarm record does not verify against SWARM.pub")
    f = m.groupdict()
    for k in ("seq", "exp", "beacon"):
        f[k] = int(f[k])
    return f


def decide(cur, now, horus_seq):
    """Return (renew: bool, reason). Raise Held for a state that must never be renewed."""
    if cur["light"] == "FR":
        raise Held("light is FR: kill means renewals stop; the record will go STALE on purpose")
    if cur["task"] != "none" or cur["h"] != EMPTY_H:
        raise Held("record carries a board; G4-min renews STANDBY (task=none) only")
    if cur["beacon"] > horus_seq:
        raise Held(f"beacon {cur['beacon']} is ahead of live _horus seq {horus_seq}; refusing")
    if now >= cur["exp"]:
        return True, f"STALE: expired {now - cur['exp']} s ago"
    if horus_seq - cur["beacon"] > MAX_BEACON_LAG:
        return True, f"STALE: beacon lags {horus_seq - cur['beacon']} beats"
    age = now - (cur["exp"] - LIFE_S)
    if age >= BEAT_S - TICK_SLACK_S:
        return True, f"beat: record is {age} s old"
    return False, f"not due: record is {age} s old, lag {horus_seq - cur['beacon']}"


def build_record(cur, now, horus_seq, sign):
    """Next record: seq+1, fresh exp, live beacon, same light, task and h. sign(bytes) -> 64 bytes."""
    body = (f"v=sw1; seq={cur['seq'] + 1}; exp={now + LIFE_S}; light={cur['light']}; "
            f"beacon={horus_seq}; task={cur['task']}; h={cur['h']}")
    txt = f"{body}; sig={hs.b64u(sign(body.encode('ascii')))}"
    if len(txt.encode("ascii")) > MAXB:
        raise Held(f"record is {len(txt)} bytes; limit {MAXB}")
    return txt


def doh_txt(name):
    """Read a TXT via public DoH. Returns (answers, ad). Read-only."""
    q = urllib.request.Request(f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT",
                               headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(q, timeout=10) as resp:
        d = json.load(resp)
    if d.get("Status") != 0:
        raise Held(f"DoH status {d.get('Status')} for {name}")
    answers = ["".join(a["data"].split('"')) for a in d.get("Answer", []) if a.get("type") == 16]
    return answers, d.get("AD") is True


def live_horus_seq():
    answers, ad = doh_txt(hs.TXT_NAME)
    if not ad or len(answers) != 1:
        raise Held("_horus is not a single DNSSEC-valid record; no trusted beacon")
    if not hs.verify_txt(answers[0], hs.load_pubkeys()):
        raise Held("_horus signature does not verify against K1/K2")
    return int(re.search(r"(?:^|; )seq=(\d+)", answers[0]).group(1))


def current_record(api):
    """Authoritative read through the Cloudflare API (live), or DoH for a dry run."""
    if api is None:
        answers, ad = doh_txt(NAME)
        if not ad or len(answers) != 1:
            raise Held("_swarm is not a single DNSSEC-valid record")
        return answers[0]
    found = json.loads(api._call("GET", f"/zones/{hs.ZONE_ID}/dns_records?type=TXT&name={NAME}"))["result"]
    if len(found) != 1:
        raise Held(f"{len(found)} _swarm records; nothing written, nothing deleted")
    return found[0]["content"].strip('"')


def write_receipt(state_path, receipt):
    """Append one audit receipt next to the state file.

    Kept here, not taken from horus_signer: the signer deployed on bld-golden can be older
    than main and lack write_audit_receipt (first live tick, 2026-12-09). Same format.
    """
    raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = dict(receipt, sha256_12=hashlib.sha256(raw).hexdigest()[:12])
    audit_path = os.path.join(os.path.dirname(os.path.abspath(state_path)), "audit_receipts.jsonl")
    with open(audit_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt, separators=(",", ":")) + "\n")
    hs.log(f"AUDIT_RECEIPT sha256_12={receipt['sha256_12']} action={receipt.get('action')}")
    return receipt


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="read only; print the record that would be written")
    ap.add_argument("--preapproved", action="store_true", help="Chi's go for live writes; writes an audit receipt")
    ap.add_argument("--non-interactive", action="store_true", help="fail closed unless --preapproved is given")
    ap.add_argument("--state", default=f"{hs.BASE}/state/swarm-renew.json")
    args = ap.parse_args(argv)
    if not args.dry_run and not args.preapproved:
        hs.log("SWARM_RENEW_REQUIRES_PREAPPROVAL: pass --preapproved (or --dry-run); nothing done")
        return 3
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        hs.log("swarm writer busy; exiting")
        return 0
    try:
        want = {"HORUS_SWARM_ED25519_PEM_B64"} | (set() if args.dry_run else {"CF_HORUS_TOKEN"})
        sec = hs.load_secrets(want)
        if want - set(sec):
            hs.log(f"missing vault slots: {sorted(want - set(sec))}; nothing done")
            return 2
        key = load_pem_private_key(base64.b64decode(sec["HORUS_SWARM_ED25519_PEM_B64"]), None)
        api = None if args.dry_run else hs.CloudflareAPI(sec["CF_HORUS_TOKEN"])
        now = int(time.time())
        horus_seq = live_horus_seq()
        cur = parse_record(current_record(api), swarm_pubkey())
        due, reason = decide(cur, now, horus_seq)
        if not due:
            hs.log(f"SWARM_SKIP {reason}")
            return 0
        txt = build_record(cur, now, horus_seq, key.sign)
        if not hs.verify_txt(txt, [swarm_pubkey()]):
            raise Held("new record does not self-verify against SWARM.pub (wrong key in vault?)")
        if args.dry_run:
            hs.log(f"DRY SWARM_RENEW {reason} :: {txt}")
            return 0
        api.txt_upsert(NAME, txt, TTL)
        hs.log(f"SWARM_RENEWED seq {cur['seq'] + 1} beacon {horus_seq} ({reason})")
        try:
            write_receipt(args.state, {
                "schema_version": 1, "action": "swarm:renew", "seq": cur["seq"] + 1,
                "beacon": horus_seq, "light": cur["light"], "reason": reason,
                "preapproved": True, "non_interactive": bool(args.non_interactive), "ts": now,
            })
        except Exception as exc:      # the record IS written; only the receipt is missing
            hs.log(f"SWARM_RECEIPT_ERROR {type(exc).__name__}; record seq {cur['seq'] + 1} was written")
            return 4
        return 0
    except Held as exc:
        hs.log(f"SWARM_HELD {exc}")
        return 1
    except Exception as exc:          # network or API error: nothing assumed written
        hs.log(f"SWARM_ERROR {type(exc).__name__}; nothing assumed written")
        return 1


if __name__ == "__main__":
    sys.exit(main())
