#!/bin/bash
# deploy-contracts.sh - deploy deploy/worker.candidate.js as Worker `horus` (adds GET/HEAD
# /contracts/silas-vance-answers.schema.json; nothing else changes).
# Run on bld-golden as root from a checkout of this repo. Default mode: dry (GET only).
# Only the literal arg "go" PUTs. Needs Chi's "go" first. Token: vault CF_API_TOKEN ("Odin").
set -euo pipefail; umask 077; export HOME=/root
R=$(cd "$(dirname "$0")/.." && pwd)
NEW=$R/deploy/worker.candidate.js; LIVE=$R/live/worker.bundle.js; META=/opt/bld-golden/horus-src/meta.json
WANT_NEW=31b360dfcf472fd5bf5843eeed24f4e35dac97a0d444ed1c7916c2b73e280b2f
WANT_LIVE=123198d951627da87f00888fa526459a46d4d4521319b5c49b8696189bcf7a4b
WANT_META=8f8ae78c285a29b0557b277c31cfe5d98c67fde630edc119a5cda8f809e770eb
WANT_BODY=2be0dbc2faf01502c5368b7765dd39c56b7bd0e9a5d782156f04a368d93ed3b7
MODE=${1:-dry}
case "$MODE" in dry|go) ;; *) echo "usage: $0 [dry|go]"; exit 2;; esac
h() { sha256sum <"$1" | cut -d' ' -f1; }
[ "$(h "$NEW")" = "$WANT_NEW" ] || { echo "BAD candidate hash"; exit 4; }
[ "$(h "$LIVE")" = "$WANT_LIVE" ] || { echo "BAD recorded live bundle hash"; exit 4; }
[ "$(h "$META")" = "$WANT_META" ] || { echo "BAD meta.json hash"; exit 4; }
node --check "$NEW" && echo "candidate parses"
node "$R/tools/gen-contract.mjs" --check
E=$(sops -d --input-type dotenv --output-type dotenv /opt/bld-golden/secrets/stack.env.sops 2>/dev/null)
T=$(printf '%s\n' "$E" | grep -E '^CF_API_TOKEN=' | head -1 | cut -d= -f2-); unset E
[ -n "$T" ] || { echo "CF_API_TOKEN empty"; exit 5; }
A=6434b48ad9cb48899c80a75c8804bade; B=https://api.cloudflare.com/client/v4/accounts/$A/workers/scripts
U=https://horus.pathofphi.com; C=/contracts/silas-vance-answers.schema.json
PATHS="/ /skills /skills.json /converge /v1/manifests /.well-known/horus.json /robots.txt /sitemap.xml /blok/index.json /nope"
W=$(mktemp -d /dev/shm/hzc.XXXX); trap 'rm -rf "$W"; unset T' EXIT
ver() { curl -s -H "Authorization: Bearer $T" "$B/$1/deployments" | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["deployments"][0]["versions"][0]["version_id"])'; }
fetch_live() { curl -s -D "$W/hdr" -H "Authorization: Bearer $T" "$B/horus/content/v2" > "$W/bin"
python3 - "$W/hdr" "$W/bin" "$1" <<'PY'
import sys,email,email.policy
h=open(sys.argv[1],encoding='latin-1').read(); ct=[l.split(':',1)[1].strip() for l in h.splitlines() if l.lower().startswith('content-type:')][-1]
m=email.message_from_bytes(b'Content-Type: '+ct.encode()+b'\r\n\r\n'+open(sys.argv[2],'rb').read(),policy=email.policy.default)
parts=list(m.iter_parts()); names=[p.get_param('name',header='content-disposition') or p.get_filename() for p in parts]
assert names==['worker.js'], "STOP: live bundle has other modules"
open(sys.argv[3],'wb').write(parts[0].get_payload(decode=True))
PY
}
snap() { for q in $PATHS; do printf '%s %s %s\n' "$q" "$(curl -s -o "$W/b" -w '%{http_code}' "$U$q")" "$(h "$W/b" | cut -c1-16)"; done; }
PREV=$(ver horus); echo "horus active version (rollback target): $PREV"
GH0=$(ver games-hub); echo "games-hub active version before: $GH0 (2026-11-13 baseline was 41063c79-6e61-4112-b8bb-15979ae84dc6)"
fetch_live "$W/now.js"
[ "$(h "$W/now.js")" = "$WANT_LIVE" ] || { echo "DRIFT_ABORT: live horus script differs from live/worker.bundle.js"; exit 3; }
echo "no drift: live horus == live/worker.bundle.js ($WANT_LIVE)"
printf 'contract route now: %s (expect 404 before deploy)\n' "$(curl -s -o /dev/null -w '%{http_code}' "$U$C")"
[ "$MODE" = go ] || { echo "DRY RUN done, nothing deployed"; exit 0; }
snap > "$W/b1"; sleep 2; snap > "$W/b2"
fetch_live "$W/now.js"
[ "$(h "$W/now.js")" = "$WANT_LIVE" ] || { echo "DRIFT_ABORT: changed just before PUT"; exit 3; }
cp "$NEW" "$W/worker.js"
RES=$(curl -s -X PUT -H "Authorization: Bearer $T" -F "metadata=@$META;type=application/json" \
  -F "worker.js=@$W/worker.js;type=application/javascript+module;filename=worker.js" "$B/horus")
echo "$RES" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("deploy success=",d.get("success"),[e.get("message") for e in d.get("errors",[])])'
sleep 8; echo "horus active version after: $(ver horus)"
GH1=$(ver games-hub); echo "games-hub active version after: $GH1"
[ "$GH0" = "$GH1" ] && echo "games-hub ISOLATION OK" || echo "games-hub ISOLATION CHANGED: $GH0 -> $GH1"
fetch_live "$W/now.js"; [ "$(h "$W/now.js")" = "$WANT_NEW" ] && echo "live horus == candidate" || echo "LIVE != candidate"
snap > "$W/af"
python3 - "$W/b1" "$W/b2" "$W/af" <<'PY'
import sys
r=lambda p:{l.split()[0]:l.split()[1:] for l in open(p)}
b1,b2,af=map(r,sys.argv[1:4]); bad=[]
for q,v in b1.items():
    vol=v!=b2[q]; ok=(af[q][0]==v[0]) if vol else (af[q]==v)
    print(("OK  " if ok else "DIFF"),q,v,"->",af[q],"(volatile: status only)" if vol else "")
    if not ok: bad.append(q)
print("OTHER ROUTES:", "unchanged" if not bad else "CHANGED %s"%bad)
PY
G=$(curl -s -D "$W/gh" -o "$W/gb" -w '%{http_code}' "$U$C")
echo "GET $C -> $G body_sha=$(h "$W/gb") (want $WANT_BODY)"
grep -iE '^(content-type|etag|cache-control|access-control-allow-origin):' "$W/gh" | tr -d '\r'
echo "HEAD -> $(curl -s -I -o /dev/null -w '%{http_code}' "$U$C")  POST -> $(curl -s -X POST -o /dev/null -w '%{http_code}' "$U$C") (want 200, 405)"
echo "rollback: wrangler rollback $PREV --name horus (see PR runbook)"
