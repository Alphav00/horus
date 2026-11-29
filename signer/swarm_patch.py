#!/usr/bin/env python3
"""swarm_patch.py: "go sw1-fix" (Chi 2026-11-22). PATCH _swarm.pathofphi.com seq N -> N+1 in the reconciled v=sw1 format.
Format: v=sw1; seq; exp=now+3600; light; beacon (<= live _horus seq); task; h; sig. Never DELETE."""
import sys, json, time, base64, hashlib, re, urllib.request
sys.path.insert(0, "/opt/bld-golden/horus/signer")
import horus_signer as hs, fcntl
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
NAME = "_swarm.pathofphi.com"; TTL = 120; MAXB = 220
LIGHT = sys.argv[sys.argv.index("--light") + 1] if "--light" in sys.argv else "GpFl3W"
TASK = sys.argv[sys.argv.index("--task") + 1] if "--task" in sys.argv else "none"
dry = "--dry-run" in sys.argv
BOARD = sys.argv[sys.argv.index("--board") + 1] if "--board" in sys.argv else None
_lock = open("/run/lock/horus-swarm.lock", "w"); fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # one writer at a time
assert LIGHT in {"GpFl3W", "IsoW", "VQ", "OcW", "FR"}, "light not allowlisted"
assert re.fullmatch(r"none|b[0-9]{1,6}", TASK), "bad task (spec v0.3: none or b<digits>)"
assert (TASK == "none") == (BOARD is None), "--board FILE is required exactly when --task is not none"
q = urllib.request.Request("https://cloudflare-dns.com/dns-query?name=_horus.pathofphi.com&type=TXT", headers={"accept": "application/dns-json"})
dq = json.load(urllib.request.urlopen(q, timeout=10))
assert dq.get("Status") == 0 and dq.get("AD") is True and dq.get("Answer"), "_horus not DNSSEC-valid; refusing"
htxt = "".join(dq["Answer"][0]["data"].split('"'))
hpubs = [load_pem_public_key(open(f"/opt/bld-golden/horus/{k}.pub.pem", "rb").read()) for k in ("K1", "K2")]
assert hs.verify_txt(htxt, hpubs), "_horus signature invalid; refusing"
beacon = int(re.search(r"seq=(\d+)", htxt).group(1))
sec = hs.load_secrets({"HORUS_SWARM_ED25519_PEM_B64", "CF_HORUS_TOKEN"})
key = load_pem_private_key(base64.b64decode(sec["HORUS_SWARM_ED25519_PEM_B64"]), None)
pub = load_pem_public_key(open("/opt/bld-golden/horus/SWARM.pub.pem", "rb").read())
api = hs.CloudflareAPI(sec["CF_HORUS_TOKEN"])
found = json.loads(api._call("GET", f"/zones/{hs.ZONE_ID}/dns_records?type=TXT&name={NAME}"))["result"]
if len(found) != 1: print(f"ABORT: {len(found)} _swarm records; nothing written"); sys.exit(3)
cur = found[0]["content"].strip('"')
assert hs.verify_txt(cur, [pub]), "current record does not verify; refusing"
seq = int(re.search(r"seq=(\d+)", cur).group(1)) + 1
raw = open(BOARD, "rb").read() if BOARD else b"[]"  # spec v0.3: h covers the exact served bytes of board.json
if BOARD: json.loads(raw)
h = hs.b64u(hashlib.sha256(raw).digest()[:16])
assert BOARD or h == "T1PNoYwrqgwDVLtfmj7L5Q", h
body = f"v=sw1; seq={seq}; exp={int(time.time()) + 3600}; light={LIGHT}; beacon={beacon}; task={TASK}; h={h}"
txt = f"{body}; sig={hs.b64u(key.sign(body.encode('ascii')))}"
assert len(txt.encode()) <= MAXB, len(txt)
assert hs.verify_txt(txt, [pub])
print("bytes", len(txt)); print("txt", txt)
if dry: sys.exit(0)
api.txt_upsert(NAME, txt, TTL)
print("PATCHED", NAME, "seq", seq)
