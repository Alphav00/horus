#!/usr/bin/env python3
"""Sign the exact /skills.json bytes for the Horus Worker.

Run this on bld-golden after the Worker that serves those bytes is deployed:

    HORUS_SIGN_WITH=K1 python3 sign_skills_index.py

The signature is over the bytes the origin serves, not over a parsed copy. It is
written to KV key ``skills:sig`` and the Worker serves it at ``/skills.json.sig``.
The private key stays in the sops vault and is never printed.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization

import horus_signer as hs

SKILLS_INDEX_KEY = "skills:sig"
SKILLS_INDEX_MAX = 256 * 1024


def load_index(path):
    """Read the exact /skills.json bytes. Nothing is reserialized."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if not raw or len(raw) > SKILLS_INDEX_MAX:
        raise hs.PublishError(f"skills index is {len(raw)} bytes; limit is {SKILLS_INDEX_MAX}")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise hs.PublishError(f"skills index is not JSON: {exc}") from exc
    if (not isinstance(doc, dict) or doc.get("kind") != "horus-skills-index"
            or not isinstance(doc.get("skills"), list)):
        raise hs.PublishError("skills index is not a horus-skills-index")
    return raw


def live_index(http, local_bytes):
    """Refuse to sign local bytes that differ from what the origin serves."""
    status, body = http.get(f"{hs.ORIGIN}/skills.json")
    if status != 200:
        raise hs.PublishError(f"skills.json HTTP {status}")
    if body != local_bytes:
        raise hs.PublishError("local skills.json differs from the bytes the origin serves")
    return body


def sign(index_bytes, sign_key, pubkeys, api):
    """Sign the bytes and store the detached signature where the Worker reads it."""
    sig = hs.b64u(sign_key(index_bytes))
    if len(sig) != 86 or not hs.verify_any(pubkeys, hs.b64u_decode(sig), index_bytes):
        raise hs.PublishError("signing key is not in the pinned public key set")
    api.kv_put(SKILLS_INDEX_KEY, sig.encode("ascii"))
    hs.log(f"SKILLS_INDEX_SIGNED bytes={len(index_bytes)} "
           f"sha256_12={hashlib.sha256(index_bytes).hexdigest()[:12]}")
    return sig


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--index", default=f"{hs.BASE}/skills.json",
                    help="local file with the exact /skills.json bytes")
    ap.add_argument("--dry-run", action="store_true", help="sign but write nothing")
    args = ap.parse_args(argv)

    slot = f"HORUS_ED25519_{os.environ.get('HORUS_SIGN_WITH', 'K1')}_PEM_B64"
    wanted = {slot} if args.dry_run else {slot, "CF_HORUS_TOKEN"}
    secrets = hs.load_secrets(wanted)
    missing = wanted - set(secrets)
    if missing:
        hs.log(f"missing vault slots: {sorted(missing)}; nothing done")
        return 2
    private_key = serialization.load_pem_private_key(base64.b64decode(secrets[slot]), password=None)
    try:
        raw = load_index(args.index)
        if not args.dry_run:
            live_index(hs.Http(), raw)
        api = hs.DryRunAPI() if args.dry_run else hs.CloudflareAPI(secrets["CF_HORUS_TOKEN"])
        sign(raw, private_key.sign, hs.load_pubkeys(), api)
    except (hs.PublishError, OSError) as exc:
        hs.log(f"HELD: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
