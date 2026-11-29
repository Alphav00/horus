#!/usr/bin/env python3
"""swarm_publish.py: G1 (Chi "go g1" + "approve sw1", 2026-11-22). Publishes _swarm.pathofphi.com seq 1, v=sw1.
CREATE only (aborts if the name exists). Never DELETE. Uses CF_HORUS_TOKEN + HORUS_SWARM key only."""
import sys, json, time, base64, hashlib, re
sys.path.insert(0, "/opt/bld-golden/horus/signer")
import horus_signer as hs
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

NAME = "_swarm.pathofphi.com"; TTL = 120
dry = "--dry-run" in sys.argv
def dns_seq():
    import urllib.request
    q = urllib.request.Request("https://cloudflare-dns.com/dns-query?name=_horus.pathofphi.com&type=TXT", headers={"accept": "application/dns-json"})
    a = json.load(urllib.request.urlopen(q, timeout=10))["Answer"][0]["data"].strip('"')
    return int(re.search(r"seq=(\d+)", a).group(1))
want = {"HORUS_SWARM_ED25519_PEM_B64"} | (set() if dry else {"CF_HORUS_TOKEN"})
sec = hs.load_secrets(want)
key = load_pem_private_key(base64.b64decode(sec["HORUS_SWARM_ED25519_PEM_B64"]), None)
pub = load_pem_public_key(open("/opt/bld-golden/horus/SWARM.pub.pem", "rb").read())
beacon = dns_seq()
h = hs.b64u(hashlib.sha256(b"[]").digest()[:16])
body = f"v=sw1; seq=1; exp={int(time.time()) + 1800}; beacon={beacon}; tasks=none; map=lat/01; h={h}"
txt = f"{body}; sig={hs.b64u(key.sign(body.encode('ascii')))}"
assert len(h) == 22 and len(txt) <= 255, len(txt)
assert hs.verify_txt(txt, [pub]), "self-verify failed"
print("len", len(txt)); print("txt", txt)
if dry: sys.exit(0)
api = hs.CloudflareAPI(sec["CF_HORUS_TOKEN"])
found = json.loads(api._call("GET", f"/zones/{hs.ZONE_ID}/dns_records?type=TXT&name={NAME}"))["result"]
if found: print("ABORT: _swarm already exists; nothing written"); sys.exit(3)
api.txt_upsert(NAME, txt, TTL)
print("CREATED", NAME, "beacon_at_mint", beacon)
