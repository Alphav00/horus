#!/usr/bin/env python3
"""Horus Lattice Beacon: signer and controller for bld-golden.

One run = one tick. A systemd timer starts it every 120 s. Each tick it may:
  - publish the first epoch (seq 1),
  - scan sightings and probe the origin when a quorum reports failure,
  - flip the light to FR after 2 failed probes, and restore it after 2 healthy ones,
  - publish a heartbeat epoch when the last one is 1800 s old.

The private key is read from the sops vault at run time and is never printed,
logged or written anywhere. Nothing here deletes a DNS record.
"""
import argparse
import base64
import copy
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "/opt/bld-golden/horus"
VAULT = "/opt/bld-golden/secrets/stack.env.sops"
ACCOUNT_ID = "6434b48ad9cb48899c80a75c8804bade"
ZONE_ID = "d1fd05d007a2123162c57fca7ffaa938"
KV_ID = "2e34e280c1a54f7489654a0c608d7ce5"
ORIGIN = "https://horus.pathofphi.com"
TXT_NAME = "_horus.pathofphi.com"
API = "https://api.cloudflare.com/client/v4"

HEARTBEAT_S = 1800
MAX_EXP_S = 3600
CLOCK_SKEW_S = 60
WINDOW_S = 300
QUORUM_K = 3
QUORUM_M = 2
TXT_MAX = 220
EPOCH_TTL_S = 7200       # epoch files expire on their own; no delete calls
TICK_SLACK_S = 10        # a timer tick may arrive a few seconds early
VERIFY_TRIES = 8
VERIFY_WAIT_S = 10
MAX_SIGHTING_KEYS = 200

FIELD = re.compile(r"^[A-Za-z0-9_/-]+$")

NEW_STATE = {
    "seq": 0, "action_seq": 0, "exp": 0, "h": "",
    "light": "GpFl3W", "prior_light": "GpFl3W",
    "period_s": 120, "range": "read", "use": "landfall", "map": "lat/01",
    "last_write": 0, "last_publish": 0, "last_probe": 0, "last_scan": 0,
    "fail_streak": 0, "ok_streak": 0, "pending_verify_seq": None,
}


class PublishError(Exception):
    pass


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def log(msg):
    print(f"horus {int(time.time())} {msg}", flush=True)


def clamp_period(period_s):
    top = min(HEARTBEAT_S // 2, MAX_EXP_S - HEARTBEAT_S - CLOCK_SKEW_S)
    return max(60, min(int(period_s), top))


def chart_hash(raw):
    """base64url of the first 16 bytes of SHA-256 over the raw chart bytes."""
    return b64u(hashlib.sha256(raw).digest()[:16])


def build_chart(template, st, client_protocol):
    chart = copy.deepcopy(template)
    chart["character"] = {
        "light": st["light"], "period_s": st["period_s"],
        "range": st["range"], "use": st["use"], "map": st["map"],
    }
    chart["gate"]["seq"] = st["seq"]
    chart["gate"]["action_seq"] = st["action_seq"]
    chart["gate"]["exp"] = st["exp"]
    chart["client_protocol"] = client_protocol
    if st["map"] != chart["chart"]["id"]:
        raise PublishError("map does not equal chart.id")
    if st["use"] not in chart["allowlisted_uses"]:
        raise PublishError("use is not allowlisted")
    if st["light"] not in chart["chart"]["light_codes"]:
        raise PublishError("light is not in chart.light_codes")
    if st["range"] not in chart["chart"]["range_scopes"]:
        raise PublishError("range is not in chart.range_scopes")
    raw = json.dumps(chart, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    zp = load_zp()
    hit = zp.first_violation(raw.decode("utf-8"))
    if hit:
        raise PublishError(f"chart fails {hit[0]} ({hit[1]!r}); refusing to sign")
    return raw


def build_txt(st, h, sign):
    """Return the signed TXT string. sign(bytes) -> 64-byte signature."""
    fields = [
        ("seq", str(st["seq"]), 6), ("exp", str(st["exp"]), 10),
        ("light", st["light"], 6), ("period", f"{st['period_s']}s", 5),
        ("range", st["range"], 4), ("use", st["use"], 8),
        ("map", st["map"], 8), ("h", h, 22),
    ]
    for name, value, width in fields:
        if not FIELD.match(value) or len(value) > width:
            raise PublishError(f"TXT field {name} is malformed or too wide")
    if len(str(st["exp"])) != 10 or len(h) != 22:
        raise PublishError("exp must be 10 digits and h 22 chars")
    body = "v=h3; " + "; ".join(f"{k}={v}" for k, v, _ in fields)
    sig = b64u(sign(body.encode("ascii")))
    txt = f"{body}; sig={sig}"
    if len(sig) != 86 or len(txt.encode("ascii")) > TXT_MAX:
        raise PublishError(f"TXT is {len(txt)} bytes; limit is {TXT_MAX}")
    return txt


def parse_txt(txt):
    out = {}
    for part in txt.split("; "):
        key, _, value = part.partition("=")
        out[key] = value
    return out


def verify_any(pubkeys, signature, message):
    for key in pubkeys:
        try:
            key.verify(signature, message)
            return True
        except InvalidSignature:
            continue
    return False


def verify_txt(txt, pubkeys):
    """Signature check only. Not a reader check: it ignores exp and beacon lag.
    To decide whether _swarm may be acted on, use swarm_read.read_swarm (spec v0.7 s0.2)."""
    body, sep, sig = txt.rpartition("; sig=")
    return bool(sep) and verify_any(pubkeys, b64u_decode(sig), body.encode("ascii"))


class Controller:
    def __init__(self, api, http, sign, pubkeys, template, client_protocol,
                 clock=time.time, sleep=time.sleep, defer_verify=False):
        self.api, self.http, self.sign, self.pubkeys = api, http, sign, pubkeys
        self.template, self.client_protocol = template, client_protocol
        self.clock, self.sleep, self.defer_verify = clock, sleep, defer_verify

    # ---- one tick -------------------------------------------------------
    def tick(self, st):
        st = dict(st)
        now = int(self.clock())
        period = st["period_s"]
        if st["seq"] == 0:
            return self.publish(st, st["light"], "first epoch")

        if st["light"] == "FR":
            # Self-healing: probe every tick, no sightings needed.
            st["ok_streak"] = st["ok_streak"] + 1 if self.probe(st, now) else 0
            if st["ok_streak"] >= 2 and now - st["last_write"] >= 2 * period:
                return self.publish(st, st["prior_light"], "origin healthy again")
        else:
            want_probe = st["fail_streak"] > 0
            if now - st["last_scan"] >= WINDOW_S - TICK_SLACK_S:
                st["last_scan"] = now
                want_probe = self.quorum_reports_failure(now) or want_probe
            if want_probe and now - st["last_probe"] >= period - TICK_SLACK_S:
                st["fail_streak"] = 0 if self.probe(st, now) else st["fail_streak"] + 1
                if st["fail_streak"] >= 2:
                    st["prior_light"] = st["light"]
                    # The danger light is written at once: no cooldown, and no
                    # external check, because the origin is the thing that is down.
                    return self.publish(st, "FR", "2 failed probes", verify=False)

        if now - st["last_publish"] >= HEARTBEAT_S - TICK_SLACK_S:
            return self.publish(st, st["light"], "heartbeat", verify=st["light"] != "FR")
        return st

    # ---- sightings ------------------------------------------------------
    def quorum_reports_failure(self, now):
        agents, prefixes = set(), set()
        for key in self.api.kv_list("s:")[:MAX_SIGHTING_KEYS]:
            try:
                rec = json.loads(self.api.kv_get(key))
            except (TypeError, ValueError):
                continue
            if not isinstance(rec, dict) or rec.get("ok") is not False:
                continue
            if now - int(rec.get("ts", 0)) > WINDOW_S:
                continue
            agents.add(key.rsplit(":", 1)[-1])      # one count per agent_id
            prefixes.add(str(rec.get("ph", "")))
        return len(agents) >= QUORUM_K and len(prefixes) >= QUORUM_M

    # ---- origin probe ---------------------------------------------------
    def probe(self, st, now):
        st["last_probe"] = now
        try:
            status, body = self.http.get(f"{ORIGIN}/.well-known/horus.json")
            gate_seq = json.loads(body)["gate"]["seq"]
        except Exception:
            return False
        # The alias can lag one epoch behind for a short time after a publish.
        return status == 200 and gate_seq >= st["seq"] - 1

    # ---- atomic epoch bump ---------------------------------------------
    def publish(self, st, light, reason, verify=True):
        now = int(self.clock())
        new = dict(st, seq=st["seq"] + 1, light=light, exp=now + MAX_EXP_S)
        raw = build_chart(self.template, new, self.client_protocol)
        chart_sig = b64u(self.sign(raw))
        h = chart_hash(raw)
        txt = build_txt(new, h, self.sign)
        if not verify_txt(txt, self.pubkeys):
            raise PublishError("signing key is not in the pinned public key set")

        seq = new["seq"]
        self.api.kv_put(f"epoch:{seq}:json", raw, ttl=EPOCH_TTL_S)
        self.api.kv_put(f"epoch:{seq}:sig", chart_sig.encode("ascii"), ttl=EPOCH_TTL_S)
        pending_verify = False
        if verify:
            pending_verify = not self.verify_external(seq, raw, chart_sig)
        self.api.txt_upsert(TXT_NAME, txt, new["period_s"])
        self.api.kv_put("alias", raw)

        new.update(h=h, last_write=now, last_publish=now, fail_streak=0, ok_streak=0, pending_verify_seq=seq if pending_verify else None)
        log(f"published seq={seq} light={light} reason={reason} txt_bytes={len(txt)}")
        return new

    def verify_external(self, seq, raw, chart_sig):
        last = "no attempt"
        tries = 1 if self.defer_verify else VERIFY_TRIES
        for attempt in range(tries):
            if attempt:
                self.sleep(VERIFY_WAIT_S)
            try:
                s1, body = self.http.get(f"{ORIGIN}/.well-known/horus/{seq}.json")
                s2, sig = self.http.get(f"{ORIGIN}/.well-known/horus/{seq}.json.sig")
            except Exception as exc:
                last = f"fetch failed: {type(exc).__name__}"
                continue
            if s1 != 200 or s2 != 200:
                last = f"status {s1}/{s2}"
                continue
            sig_text = sig.decode("ascii", "replace").strip()
            if body != raw or sig_text != chart_sig:
                last = "served bytes differ from what was written"
                continue
            if not verify_any(self.pubkeys, b64u_decode(sig_text), body):
                last = "served signature does not verify"
                continue
            return True
        if self.defer_verify:
            log(f"PENDING_VERIFY seq={seq} reason={last}")
            return False
        raise PublishError(f"external check failed for seq {seq}: {last}; TXT not written")


# ---- real clients --------------------------------------------------------
class CloudflareAPI:
    def __init__(self, token):
        self._token = token

    def _call(self, method, path, body=None, content_type="application/json"):
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        req = urllib.request.Request(f"{API}{path}", data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._token}")
        if data is not None:
            req.add_header("Content-Type", content_type)
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read()

    def kv_put(self, key, value, ttl=None):
        q = f"?expiration_ttl={ttl}" if ttl else ""
        path = f"/accounts/{ACCOUNT_ID}/storage/kv/namespaces/{KV_ID}/values/{urllib.request.quote(key, safe='')}{q}"
        self._call("PUT", path, value, "application/octet-stream")

    def kv_get(self, key):
        path = f"/accounts/{ACCOUNT_ID}/storage/kv/namespaces/{KV_ID}/values/{urllib.request.quote(key, safe='')}"
        return self._call("GET", path).decode("utf-8")

    def kv_list(self, prefix):
        path = f"/accounts/{ACCOUNT_ID}/storage/kv/namespaces/{KV_ID}/keys?prefix={urllib.request.quote(prefix, safe='')}&limit=1000"
        return [k["name"] for k in json.loads(self._call("GET", path))["result"]]

    def txt_upsert(self, name, txt, ttl):
        """CREATE when absent, PATCH when present. Never DELETE."""
        found = json.loads(self._call("GET", f"/zones/{ZONE_ID}/dns_records?type=TXT&name={name}"))["result"]
        record = {"type": "TXT", "name": name, "content": f'"{txt}"', "ttl": ttl}
        if not found:
            self._call("POST", f"/zones/{ZONE_ID}/dns_records", record)
        elif len(found) == 1:
            self._call("PATCH", f"/zones/{ZONE_ID}/dns_records/{found[0]['id']}", {"content": record["content"], "ttl": ttl})
        else:
            raise PublishError(f"{len(found)} TXT records at {name}; fix by hand, nothing was deleted")


class DryRunAPI:
    """Offline stand-in for --dry-run: logs what would be written, writes nothing."""

    def kv_put(self, key, value, ttl=None):
        log(f"DRY kv_put {key} bytes={len(value)} ttl={ttl}")

    def kv_get(self, key):
        return "null"

    def kv_list(self, prefix):
        return []

    def txt_upsert(self, name, txt, ttl):
        log(f"DRY txt_upsert {name} ttl={ttl} bytes={len(txt)} :: {txt}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None                      # never follow a redirect


class Http:
    def __init__(self):
        self._opener = urllib.request.build_opener(_NoRedirect)

    def get(self, url):
        try:
            with self._opener.open(url, timeout=15) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, b""


def load_zp():
    """ZP-01..06 from signer/zp.py + signer/zp-rules.json, byte copies of contracts/ (a test keeps
    them equal), so deploying signer/* is enough. Loaded only when a chart is signed: the _swarm
    renewer imports this module and must not depend on it. Missing or broken: refuse to sign."""
    try:
        import zp
        zp.load_rules()
    except Exception as exc:
        raise PublishError(f"ZP gate unavailable ({type(exc).__name__}: {exc}); refusing to sign") from exc
    return zp


def load_secrets(names):
    """Decrypt the vault in memory and return only the named slots."""
    env = dict(os.environ, HOME="/root")
    out = subprocess.run(
        ["sops", "-d", "--input-type", "dotenv", "--output-type", "dotenv", VAULT],
        capture_output=True, text=True, check=True, env=env,
    ).stdout
    found = {}
    for line in out.splitlines():
        key, sep, value = line.partition("=")
        value = value.strip().strip('"')
        if sep and key in names and value:     # an empty slot counts as missing
            found[key] = value
    return found


def load_pubkeys():
    keys = []
    for name in ("K1", "K2"):
        with open(f"{BASE}/{name}.pub", encoding="ascii") as fh:
            keys.append(Ed25519PublicKey.from_public_bytes(b64u_decode(fh.read().strip())))
    return keys


def write_audit_receipt(state_path, receipt):
    raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = dict(receipt, sha256_12=hashlib.sha256(raw).hexdigest()[:12])
    audit_path = os.path.join(os.path.dirname(os.path.abspath(state_path)), "audit_receipts.jsonl")
    with open(audit_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt, separators=(",", ":")) + "\n")
    log(f"AUDIT_RECEIPT sha256_12={receipt['sha256_12']} action={receipt.get('action')}")
    return receipt


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="write nothing to Cloudflare or to the state file")
    ap.add_argument("--preapproved", action="store_true", help="explicit pre-approved non-interactive gate bypass with audit receipt")
    ap.add_argument("--non-interactive", action="store_true", help="fail closed unless --preapproved is explicitly provided")
    ap.add_argument("--async-verify", action="store_true", help="decouple external verify from blocking sleep loops")
    ap.add_argument("--state", default=f"{BASE}/state/state.json")
    args = ap.parse_args()
    if args.non_interactive and not args.preapproved and not args.dry_run:
        log("NON_INTERACTIVE_REQUIRES_PREAPPROVAL: pass --preapproved to authorize")
        return 3

    os.makedirs(os.path.dirname(args.state), exist_ok=True)
    lock = open(f"{args.state}.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another tick is still running; exiting")
        return 0

    key_slot = f"HORUS_ED25519_{os.environ.get('HORUS_SIGN_WITH', 'K1')}_PEM_B64"
    wanted = {key_slot} if args.dry_run else {key_slot, "CF_HORUS_TOKEN"}
    secrets = load_secrets(wanted)
    missing = wanted - set(secrets)
    if missing:
        log(f"missing vault slots: {sorted(missing)}; nothing done")
        return 2
    private_key = serialization.load_pem_private_key(base64.b64decode(secrets[key_slot]), password=None)

    with open(f"{BASE}/signer/chart.template.json", encoding="utf-8") as fh:
        template = json.load(fh)
    with open(f"{BASE}/signer/client_protocol.txt", encoding="utf-8") as fh:
        client_protocol = fh.read()
    try:
        with open(args.state, encoding="utf-8") as fh:
            state = {**NEW_STATE, **json.load(fh)}
    except FileNotFoundError:
        state = dict(NEW_STATE)

    api = DryRunAPI() if args.dry_run else CloudflareAPI(secrets["CF_HORUS_TOKEN"])
    ctl = Controller(api, Http(), private_key.sign, load_pubkeys(), template, client_protocol, defer_verify=args.async_verify)
    try:
        if args.dry_run and state["seq"] == 0:
            ctl.publish(state, state["light"], "dry run", verify=False)
            return 0
        new_state = ctl.tick(state)
    except PublishError as exc:
        log(f"HELD: {exc}")
        return 1
    except Exception as exc:              # network or API error: state is left as it was
        log(f"ERROR: {type(exc).__name__}; state unchanged")
        return 1
    if not args.dry_run:
        tmp = f"{args.state}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(new_state, fh, indent=1)
        os.replace(tmp, args.state)
        if args.preapproved:
            write_audit_receipt(args.state, {
                "schema_version": 1,
                "action": "signer:tick",
                "seq": new_state.get("seq"),
                "preapproved": True,
                "non_interactive": bool(args.non_interactive),
                "ts": int(time.time()),
            })
    return 0


if __name__ == "__main__":
    sys.exit(main())
