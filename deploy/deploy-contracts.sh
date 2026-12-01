#!/bin/bash
# deploy-contracts.sh - deploy deploy/worker.candidate.js as Worker `horus` (adds GET/HEAD
# /contracts/silas-vance-answers.schema.json; nothing else changes).
# Run on bld-golden as root from a clean checkout of this repo:
#   bash deploy/deploy-contracts.sh dry <reviewed-head-sha>    reads only (GET)
#   bash deploy/deploy-contracts.sh go  <reviewed-head-sha>    PUTs; needs Chi's "go" first
# Token: vault slot CF_API_TOKEN ("Odin"), read from stack.env.sops, passed to curl/python in a
# mode-600 header file under /dev/shm, never on argv, never printed. HORUS_TOKEN_SLOT overrides the
# slot for read-only dry runs only.
set -euo pipefail; umask 077; export HOME=/root
MODE=${1:-}; WANT_HEAD=${2:-}
case "$MODE" in dry|go) ;; *) echo "usage: $0 dry|go <reviewed-head-sha>"; exit 2;; esac
SLOT=${HORUS_TOKEN_SLOT:-CF_API_TOKEN}
[ "$MODE" = dry ] || [ "$SLOT" = CF_API_TOKEN ] || { echo "go uses CF_API_TOKEN only"; exit 2; }
R=$(cd "$(dirname "$0")/.." && pwd)
NEW=$R/deploy/worker.candidate.js; LIVE=$R/live/worker.bundle.js; META=$R/deploy/meta.json; CF="python3 $R/deploy/cfstate.py"
WANT_NEW=31b360dfcf472fd5bf5843eeed24f4e35dac97a0d444ed1c7916c2b73e280b2f
WANT_LIVE=123198d951627da87f00888fa526459a46d4d4521319b5c49b8696189bcf7a4b
WANT_META=8f8ae78c285a29b0557b277c31cfe5d98c67fde630edc119a5cda8f809e770eb
WANT_BODY=2be0dbc2faf01502c5368b7765dd39c56b7bd0e9a5d782156f04a368d93ed3b7
A=6434b48ad9cb48899c80a75c8804bade; B=https://api.cloudflare.com/client/v4/accounts/$A/workers/scripts
U=https://horus.pathofphi.com; C=/contracts/silas-vance-answers.schema.json
PATHS="/ /skills /skills.json /converge /v1/manifests /.well-known/horus.json /robots.txt /sitemap.xml /blok/index.json /nope"
h() { sha256sum <"$1" | cut -d' ' -f1; }
PUT_DONE=0; PREV=""; W=""
rollback_help() {
  echo "ROLLBACK (run on bld-golden as root):"
  echo "  export HOME=/root; E=\$(sops -d --input-type dotenv --output-type dotenv /opt/bld-golden/secrets/stack.env.sops 2>/dev/null)"
  echo "  export CLOUDFLARE_API_TOKEN=\$(printf '%s\\n' \"\$E\" | grep -E '^CF_API_TOKEN=' | cut -d= -f2-); unset E"
  echo "  export CLOUDFLARE_ACCOUNT_ID=$A"
  echo "  wrangler rollback $PREV --name horus -m 'revert contract route' -y; unset CLOUDFLARE_API_TOKEN"
}
on_exit() { rc=$?; [ -n "$W" ] && rm -rf "$W"
  if [ "$PUT_DONE" = 1 ] && [ "$rc" != 0 ]; then echo "POST-DEPLOY CHECK FAILED (exit $rc)"; rollback_help; fi; }
trap on_exit EXIT
die() { echo "FAIL: $1"; exit "${2:-1}"; }

echo "script sha256: $(h "$0")"
cd "$R"
[ -z "$(git status --porcelain)" ] || die "checkout not clean" 8
HEAD=$(git rev-parse HEAD); echo "checkout HEAD: $HEAD"
[ -n "$WANT_HEAD" ] && [ "$HEAD" = "$WANT_HEAD" ] || die "HEAD != reviewed sha '$WANT_HEAD'" 8
[ "$(h "$NEW")" = "$WANT_NEW" ] || die "candidate hash" 4
[ "$(h "$LIVE")" = "$WANT_LIVE" ] || die "recorded live bundle hash" 4
[ "$(h "$META")" = "$WANT_META" ] || die "deploy/meta.json hash" 4
node --check "$NEW" || die "candidate does not parse" 4
echo "candidate parses"
node "$R/tools/gen-contract.mjs" --check || die "generated files drift" 4

W=$(mktemp -d /dev/shm/hzc.XXXX)
E=$(sops -d --input-type dotenv --output-type dotenv /opt/bld-golden/secrets/stack.env.sops 2>/dev/null) || die "sops decrypt failed" 5
T=$(printf '%s\n' "$E" | grep -E "^$SLOT=" | head -1 | cut -d= -f2-) || true; unset E
[ -n "$T" ] || die "$SLOT empty" 5
printf 'Authorization: Bearer %s\n' "$T" > "$W/auth"; unset T
echo "token slot: $SLOT (passed via header file)"

fetch_live() { curl -sf -D "$W/hdr" -H @"$W/auth" "$B/horus/content/v2" > "$W/bin" || die "read live script content" 3; parse_live "$1"; }
parse_live() { python3 - "$W/hdr" "$W/bin" "$1" <<'PY'
import sys,email,email.policy
h=open(sys.argv[1],encoding='latin-1').read(); ct=[l.split(':',1)[1].strip() for l in h.splitlines() if l.lower().startswith('content-type:')][-1]
m=email.message_from_bytes(b'Content-Type: '+ct.encode()+b'\r\n\r\n'+open(sys.argv[2],'rb').read(),policy=email.policy.default)
parts=list(m.iter_parts()); names=[p.get_param('name',header='content-disposition') or p.get_filename() for p in parts]
assert names==['worker.js'], "STOP: live bundle has other modules"
open(sys.argv[3],'wb').write(parts[0].get_payload(decode=True))
PY
}
snap() { for q in $PATHS; do printf '%s %s %s\n' "$q" "$(curl -s -o "$W/b" -w '%{http_code}' "$U$q")" "$(h "$W/b" | cut -c1-16)"; done; }
single() { python3 - "$1" "$2" <<'PY'
import json,sys
v=json.load(open(sys.argv[1]))[sys.argv[2]]["versions"]
if len(v)!=1 or v[0]["percentage"]!=100: sys.exit("split deployment live: %s"%v)
print(v[0]["version_id"])
PY
}

$CF snapshot "$W/auth" "$W/s0.json" || die "read-only state snapshot" 3
PREV=$(single "$W/s0.json" horus_active) || die "horus has a split deployment; resolve it first" 9
single "$W/s0.json" games_hub_active >/dev/null || die "games-hub has a split deployment" 9
echo "horus active version (rollback target): $PREV"
echo "games-hub (2026-11-13 baseline was 41063c79-6e61-4112-b8bb-15979ae84dc6; compared below against the version read now)"
$CF settings-check "$META" "$W/s0.json" || die "deploy/meta.json does not match live horus settings" 6
fetch_live "$W/now.js"
[ "$(h "$W/now.js")" = "$WANT_LIVE" ] || die "DRIFT_ABORT: live horus script differs from live/worker.bundle.js" 3
echo "no drift: live horus == live/worker.bundle.js ($WANT_LIVE)"
printf 'contract route now: %s (expect 404 before deploy)\n' "$(curl -s -o /dev/null -w '%{http_code}' "$U$C")"
[ "$MODE" = go ] || { echo "DRY RUN done, nothing deployed"; exit 0; }

snap > "$W/b1"; sleep 2; snap > "$W/b2"
fetch_live "$W/now.js"
[ "$(h "$W/now.js")" = "$WANT_LIVE" ] || die "DRIFT_ABORT: changed just before PUT" 3
cp "$NEW" "$W/worker.js"
PUT_DONE=1
curl -s -X PUT -H @"$W/auth" -F "metadata=@$META;type=application/json" \
  -F "worker.js=@$W/worker.js;type=application/javascript+module;filename=worker.js" "$B/horus" > "$W/put.json" || true
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print("deploy success=",d.get("success"),[e.get("message") for e in d.get("errors",[])]);sys.exit(0 if d.get("success") is True else 1)' "$W/put.json" || die "PUT not successful" 10
# Wait for the new version to be active and served: retry every 5 s for up to 60 s.
NOW=""; LIVE_OK=0
for i in $(seq 1 12); do
  sleep 5
  if $CF snapshot "$W/auth" "$W/s1.json" >/dev/null 2>&1 && NOW=$(single "$W/s1.json" horus_active 2>/dev/null) \
     && [ "$NOW" != "$PREV" ] \
     && curl -sf -D "$W/hdr" -H @"$W/auth" "$B/horus/content/v2" > "$W/bin" 2>/dev/null && parse_live "$W/now.js" 2>/dev/null \
     && [ "$(h "$W/now.js")" = "$WANT_NEW" ]; then LIVE_OK=1; break; fi
  echo "post-deploy check $i/12: not yet"
done
[ "$LIVE_OK" = 1 ] || die "after 60 s: horus not on a single new version serving the candidate (last read: '${NOW:-none}')" 11
echo "horus active version after: $NOW"
echo "live horus == candidate"
$CF compare "$W/s0.json" "$W/s1.json" || die "isolation: games-hub, settings, domains, workers.dev or routes CHANGED" 11
snap > "$W/af"
python3 - "$W/b1" "$W/b2" "$W/af" <<'PY' || die "other routes CHANGED" 11
import sys
r=lambda p:{l.split()[0]:l.split()[1:] for l in open(p)}
b1,b2,af=map(r,sys.argv[1:4]); bad=[]
for q,v in b1.items():
    vol=v!=b2[q]; ok=(af[q][0]==v[0]) if vol else (af[q]==v)
    print(("OK  " if ok else "DIFF"),q,v,"->",af[q],"(volatile: status only)" if vol else "")
    if not ok: bad.append(q)
print("OTHER ROUTES:", "unchanged" if not bad else "CHANGED %s"%bad); sys.exit(1 if bad else 0)
PY
G=$(curl -s -D "$W/gh" -o "$W/gb" -w '%{http_code}' "$U$C")
echo "GET $C -> $G body_sha=$(h "$W/gb")"
[ "$G" = 200 ] && [ "$(h "$W/gb")" = "$WANT_BODY" ] || die "contract GET status/body" 11
python3 - "$W/gh" "$WANT_BODY" <<'PY' || die "contract headers" 11
import sys
h={l.split(':',1)[0].strip().lower():l.split(':',1)[1].strip() for l in open(sys.argv[1],encoding='latin-1') if ':' in l}
want={"content-type":"application/schema+json; charset=utf-8","access-control-allow-origin":"*","cache-control":"public, max-age=300","etag":'"%s"'%sys.argv[2]}
bad={k:h.get(k) for k,v in want.items() if h.get(k)!=v}; print("headers", "ok" if not bad else "BAD %s"%bad); sys.exit(1 if bad else 0)
PY
HD=$(curl -s -I -o /dev/null -w '%{http_code}' "$U$C"); PO=$(curl -s -X POST -o /dev/null -w '%{http_code}' "$U$C")
echo "HEAD -> $HD  POST -> $PO"
[ "$HD" = 200 ] && [ "$PO" = 405 ] || die "HEAD/POST status" 11
echo "DEPLOY OK. Rollback if needed later:"; rollback_help
