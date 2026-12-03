#!/usr/bin/env python3
"""Read-only Cloudflare state for deploy-contracts.sh. Only GET requests; never prints secret values.

  cfstate.py snapshot AUTHFILE OUT.json          horus + games-hub state (fails closed on any read error)
  cfstate.py settings-check META.json SNAP.json  exit 6 unless META's settings equal live horus settings
  cfstate.py compare BEFORE.json AFTER.json      exit 7 if anything but horus's active version changed

AUTHFILE holds one line "Authorization: Bearer <token>" (mode 600); the token never goes on argv.
"""
import json
import sys
import urllib.error
import urllib.request

ACCOUNT = "6434b48ad9cb48899c80a75c8804bade"
ZONE_NAME = "pathofphi.com"
API = "https://api.cloudflare.com/client/v4"
# Settings deploy/meta.json sends with the PUT; each must equal what is live.
FIELDS = ["bindings", "compatibility_date", "compatibility_flags", "logpush", "observability",
          "placement", "tail_consumers", "usage_model"]
EMPTY = {"compatibility_flags": [], "placement": {}, "tail_consumers": [], "logpush": False}
# Per-version metadata, not configuration: excluded from the settings-equality check and from compare.
# https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/script_and_version_settings/methods/get/
# "Annotations for the Worker version. Annotations are not inherited across settings updates; omitting this
# field means the new version will have no annotations." workers/triggered_by "is read-only and set by the server".
PER_VERSION = ["annotations"]
SENDABLE_ANNOTATIONS = {"workers/message", "workers/tag"}


def get(auth, path, what):
    req = urllib.request.Request(API + path, headers={"Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"READ_FAIL {what}: http={e.code}")
    except Exception as e:  # network, JSON
        sys.exit(f"READ_FAIL {what}: {type(e).__name__}")
    if not d.get("success"):
        sys.exit(f"READ_FAIL {what}: {[x.get('message') for x in d.get('errors', [])]}")
    return d["result"]


def active(auth, script):
    deps = get(auth, f"/accounts/{ACCOUNT}/workers/scripts/{script}/deployments", f"{script} deployments")["deployments"]
    cur = max(deps, key=lambda x: x["created_on"])
    return {"deployment_id": cur["id"], "created_on": cur["created_on"],
            "versions": [{"version_id": v["version_id"], "percentage": v["percentage"]} for v in cur["versions"]]}


def norm_settings(s):
    out = {}
    for f in FIELDS:
        v = s.get(f)
        out[f] = EMPTY.get(f) if v is None and f in EMPTY else v
    b = out.get("bindings") or []
    out["secret_names"] = sorted(x["name"] for x in b if x.get("type") == "secret_text")
    out["bindings"] = sorted((x for x in b if x.get("type") != "secret_text"), key=lambda x: x["name"])
    return out


def snapshot(authfile, outfile):
    auth = open(authfile).read().strip().split(":", 1)[1].strip()
    zones = get(auth, f"/zones?name={ZONE_NAME}", "zone lookup")
    if len(zones) != 1:
        sys.exit(f"READ_FAIL zone lookup: {len(zones)} zones")
    zid = zones[0]["id"]
    s = get(auth, f"/accounts/{ACCOUNT}/workers/scripts/horus/settings", "horus settings")
    snap = {
        "horus_active": active(auth, "horus"),
        "games_hub_active": active(auth, "games-hub"),
        "horus_settings": norm_settings(s),
        # Every live settings key meta.json does not send, with its full value (settings carry no secret values).
        "horus_settings_other": {k: s[k] for k in sorted(s) if k not in FIELDS + PER_VERSION},
        # Recorded for the log only; changes with every upload, so compare() ignores it.
        "horus_version_meta": {k: s.get(k) for k in PER_VERSION},
        "horus_workers_dev": get(auth, f"/accounts/{ACCOUNT}/workers/scripts/horus/subdomain", "horus workers.dev"),
        "horus_custom_domains": sorted(
            ({k: d.get(k) for k in ("hostname", "service", "environment", "zone_name")}
             for d in get(auth, f"/accounts/{ACCOUNT}/workers/domains?service=horus", "horus custom domains")),
            key=lambda d: d["hostname"]),
        "zone_routes": sorted(({"pattern": r["pattern"], "script": r.get("script")}
                               for r in get(auth, f"/zones/{zid}/workers/routes", "zone routes")),
                              key=lambda r: r["pattern"]),
    }
    json.dump(snap, open(outfile, "w"), indent=1, sort_keys=True)
    a = snap["horus_active"]
    print("horus deployment", a["deployment_id"], "versions", [(v["version_id"], v["percentage"]) for v in a["versions"]])
    g = snap["games_hub_active"]
    print("games-hub versions", [(v["version_id"], v["percentage"]) for v in g["versions"]])
    print("horus custom domains", [d["hostname"] for d in snap["horus_custom_domains"]],
          "| workers.dev", snap["horus_workers_dev"],
          "| zone routes to horus", [r["pattern"] for r in snap["zone_routes"] if r["script"] == "horus"])
    print("horus secret names (values never read)", snap["horus_settings"]["secret_names"])


def redacted_diff(want, have, path=""):
    """Yield lines naming what differs, without values for bindings."""
    if path == "bindings":
        w = {b["name"]: b for b in want}
        h = {b["name"]: b for b in have}
        for n in sorted(set(w) | set(h)):
            if n not in h:
                yield f"bindings: {n} ({w[n].get('type')}) would be ADDED (not live)"
            elif n not in w:
                yield f"bindings: {n} ({h[n].get('type')}) is live but would be DROPPED"
            elif w[n] != h[n]:
                keys = sorted(k for k in set(w[n]) | set(h[n]) if w[n].get(k) != h[n].get(k))
                yield f"bindings: {n} ({h[n].get('type')}) differs in {keys} (values not shown)"
        return
    if isinstance(want, dict) and isinstance(have, dict):
        for k in sorted(set(want) | set(have)):
            yield from redacted_diff(want.get(k), have.get(k), f"{path}.{k}" if path else k)
    elif want != have:
        yield f"{path}: send={json.dumps(want)} live={json.dumps(have)}"


def settings_check(metafile, snapfile):
    meta = json.load(open(metafile))
    live = json.load(open(snapfile))["horus_settings"]
    send = norm_settings({f: meta.get(f) for f in FIELDS})
    if any(b.get("type") == "secret_text" for b in meta.get("bindings", [])):
        sys.exit("SETTINGS_ABORT: meta.json must not carry secret_text bindings")
    if meta.get("keep_bindings") != ["secret_text"] or meta.get("main_module") != "worker.js":
        sys.exit("SETTINGS_ABORT: meta.json keep_bindings/main_module changed")
    ann = meta.get("annotations")
    if not (isinstance(ann, dict) and ann and set(ann) <= SENDABLE_ANNOTATIONS
            and all(isinstance(v, str) for v in ann.values())):
        sys.exit("SETTINGS_ABORT: meta.json annotations must be strings under %s only" % sorted(SENDABLE_ANNOTATIONS))
    lines = [l for f in FIELDS for l in redacted_diff(send[f], live[f], f)]
    other = json.load(open(snapfile))["horus_settings_other"]
    # A key the PUT does not send could be reset by it: it must be absent (or empty/null) live.
    lines += [f"{k}: set live but not sent by deploy/meta.json (value not shown)"
              for k, v in sorted(other.items()) if v not in (None, [], {}, "")]
    if lines:
        print("SETTINGS DIFF (deploy/meta.json vs live horus):")
        for l in lines:
            print("  " + l)
        sys.exit(6)
    print("new version annotations (per-version, not compared):", json.dumps(ann, sort_keys=True))
    print("settings match live:", ", ".join(FIELDS), "| bindings", [(b["name"], b["type"]) for b in live["bindings"]],
          "| secrets kept by keep_bindings", live["secret_names"])


def compare(before, after):
    b, a = json.load(open(before)), json.load(open(after))
    bad = [k for k in sorted(set(b) | set(a)) if k not in ("horus_active", "horus_version_meta") and b.get(k) != a.get(k)]
    for k in bad:
        if k == "horus_settings":
            for l in [l for f in sorted(set(b[k]) | set(a[k])) for l in redacted_diff(b[k].get(f), a[k].get(f), f)]:
                print("CHANGED", l)
        elif k == "horus_settings_other":
            print("CHANGED settings keys (values not shown):",
                  sorted(x for x in set(b[k]) | set(a[k]) if b[k].get(x) != a[k].get(x)))
        else:
            print("CHANGED", k, json.dumps(b.get(k)), "->", json.dumps(a.get(k)))
    if bad:
        sys.exit(7)
    print("unchanged: games-hub version, horus settings, custom domains, workers.dev, zone routes")


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    {"snapshot": snapshot, "settings-check": settings_check, "compare": compare}[cmd](*args)
