#!/usr/bin/env python3
"""swarm_read.py: the _swarm reader check from swarm spec v0.7 (SW-1).

read_swarm() runs reader checks 1-7 of spec section 0 and returns one record
state (section 0.1) and, when the record is not usable, one fail code
(section 0.2). The fail order is fixed:

    REJECT_UNVERIFIED  (checks 1, 2, 3, 7)  before
    ABORT_STALE        (checks 4, 5)        before
    HEAVE_TO           (check 6, or a peer reading a different light)

so a forged FR reads UNVERIFIED and an expired FR still reads STALE (with
alert_chi set, because a kill must never be lost).

horus_signer.verify_txt checks a signature only. It is a building block for
check 2 and never a full reader check: use read_swarm before any side effect.

This file only reads. It writes no DNS record, no KV key and no state file.
Run as a script it queries DoH and exits 0 only for LIVE or STANDBY.
"""
import hashlib
import json
import re
import sys
import time
import urllib.request

import horus_signer as hs

MAX_BEACON_LAG = 3                     # beats; Chi 2026-12-09, spec v0.7 section 0
EMPTY_BOARD_H = "T1PNoYwrqgwDVLtfmj7L5Q"  # hash of b"[]", the board for task=none
SWARM_RE = re.compile(
    r"^v=sw1; seq=(?P<seq>[1-9][0-9]*); exp=(?P<exp>[0-9]{10}); "
    r"light=(?P<light>GpFl3W|IsoW|VQ|OcW|FR); beacon=(?P<beacon>[1-9][0-9]*); "
    r"task=(?P<task>none|b[0-9]{1,6}); h=(?P<h>[A-Za-z0-9_-]{22}); sig=[A-Za-z0-9_-]{86}$")
HORUS_SEQ_RE = re.compile(r"^v=h3; seq=(?P<seq>[1-9][0-9]*); ")

REJECT_UNVERIFIED = "REJECT_UNVERIFIED"
ABORT_STALE = "ABORT_STALE"
HEAVE_TO = "HEAVE_TO"


def _result(state, code, reason, **extra):
    out = {"state": state, "code": code, "reason": reason, "alert_chi": state == "DARK"}
    out.update(extra)
    return out


def _unverified(reason, **extra):
    return _result("UNVERIFIED", REJECT_UNVERIFIED, reason, **extra)


def _verify(txt, pubkeys):
    """verify_txt that fails closed: a malformed base64url sig is a bad signature."""
    try:
        return hs.verify_txt(txt, pubkeys)
    except ValueError:                 # binascii.Error is a ValueError
        return False


def read_swarm(swarm_answers, swarm_ad, horus_answers, horus_ad,
               swarm_pubs, horus_pubs, now, board_bytes=None, peer_lights=()):
    """Return the reader result for one _swarm lookup.

    swarm_answers / horus_answers: the TXT strings DNS returned (quotes removed).
    swarm_ad / horus_ad: the DNSSEC AD bit of each answer.
    board_bytes: the exact served bytes of board.json, needed when task != none.
    peer_lights: (seq, light) pairs other agents reported, for the HEAVE_TO rule.
    """
    # -- UNVERIFIED: checks 1, 2, 3, 7 --------------------------------------
    if not swarm_answers:
        return _unverified("no _swarm answer")
    if len(swarm_answers) != 1:
        return _unverified(f"{len(swarm_answers)} _swarm answers; exactly one is allowed")
    if swarm_ad is not True:
        return _unverified("_swarm DNSSEC AD is not true")
    txt = swarm_answers[0]
    m = SWARM_RE.match(txt or "")
    if not m:
        return _unverified("_swarm record is empty or does not parse as v=sw1")
    if not _verify(txt, swarm_pubs):
        return _unverified("_swarm signature does not verify against SWARM.pub")
    if not horus_answers or len(horus_answers) != 1 or horus_ad is not True:
        return _unverified("_horus is missing, not unique or not DNSSEC-valid")
    hm = HORUS_SEQ_RE.match(horus_answers[0] or "")
    if not hm or not _verify(horus_answers[0], horus_pubs):
        return _unverified("_horus is not K1/K2-signed; its seq can't be trusted")
    rec = {k: (int(v) if k in ("seq", "exp", "beacon") else v) for k, v in m.groupdict().items()}
    horus_seq = int(hm.group("seq"))
    if rec["task"] != "none":
        if board_bytes is None or hs.b64u(hashlib.sha256(board_bytes).digest()[:16]) != rec["h"]:
            return _unverified("board.json does not match h")
    elif rec["h"] != EMPTY_BOARD_H:
        return _unverified("task=none but h is not the hash of []")

    lag = horus_seq - rec["beacon"]
    facts = {"seq": rec["seq"], "exp": rec["exp"], "now": int(now), "beacon": rec["beacon"],
             "horus_seq": horus_seq, "lag": lag, "light": rec["light"], "task": rec["task"]}

    # -- STALE: checks 4, 5 ---------------------------------------------------
    stale = []
    if now >= rec["exp"]:
        stale.append(f"expired {int(now) - rec['exp']} s ago")
    if lag > MAX_BEACON_LAG:
        stale.append(f"beacon lags _horus by {lag} beats (max {MAX_BEACON_LAG})")
    if lag < 0:
        stale.append(f"beacon {rec['beacon']} is ahead of _horus seq {horus_seq}")
    if stale:
        out = _result("STALE", ABORT_STALE, "; ".join(stale), **facts)
        out["alert_chi"] = rec["light"] == "FR"      # a kill must never be lost
        return out

    # -- DARK: check 6, or peers disagree on the light ------------------------
    if rec["light"] == "FR":
        return _result("DARK", HEAVE_TO, "light is FR", **facts)
    for peer_seq, peer_light in peer_lights:
        if peer_seq == rec["seq"] and peer_light != rec["light"]:
            return _result("DARK", HEAVE_TO,
                           f"a peer read light={peer_light} for seq {peer_seq}", **facts)

    if rec["task"] == "none":
        return _result("STANDBY", None, "fresh, no board", **facts)
    return _result("LIVE", None, "fresh, board verified", **facts)


# ---- command line ----------------------------------------------------------
def _doh(name):
    q = urllib.request.Request(f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT",
                               headers={"accept": "application/dns-json"})
    d = json.load(urllib.request.urlopen(q, timeout=10))
    if d.get("Status") != 0:
        return [], False
    return ["".join(a["data"].split('"')) for a in d.get("Answer", []) if a.get("type") == 16], d.get("AD") is True


def main():
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    base = "/opt/bld-golden/horus"
    swarm_pubs = [load_pem_public_key(open(f"{base}/SWARM.pub.pem", "rb").read())]
    horus_pubs = [load_pem_public_key(open(f"{base}/{k}.pub.pem", "rb").read()) for k in ("K1", "K2")]
    try:
        s_ans, s_ad = _doh("_swarm.pathofphi.com")
        h_ans, h_ad = _doh("_horus.pathofphi.com")
    except Exception as exc:
        out = _unverified(f"lookup failed: {type(exc).__name__}")
    else:
        out = read_swarm(s_ans, s_ad, h_ans, h_ad, swarm_pubs, horus_pubs, time.time())
    print(json.dumps(out, sort_keys=True))
    return 0 if out["code"] is None else 1


if __name__ == "__main__":
    sys.exit(main())
