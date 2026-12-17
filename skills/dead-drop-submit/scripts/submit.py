#!/usr/bin/env python3
"""Build, sign, check and write a queenb.drop.v1 dead-drop envelope.

    submit.py build --payload P.json --seq N --light L --agent-id ID --role R
                    --model-seat S --key-id KID --queue Q [--ttl S] [--linear-ref X]
                    [--iat YYYY-MM-DDTHH:MM:SSZ] [--outbox DIR]
    submit.py verify ENVELOPE.json --public-key B64U

The signing key is a PEM Ed25519 private key named by $DROP_SIGNING_KEY_FILE.
Its bytes are never printed. Chart keys k1/k2 are refused.

build writes <outbox>/<drop_id>.json (default ./outbox) only after the
envelope passes the JSON Schema and its own verify. The write is idempotent:
the same drop_id with the same bytes is OK; different bytes are refused.
Sending the envelope anywhere is a separate step that needs Chi's go.

Exit: 0 ok, 1 refused (check failed), 2 usage or config.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

SCHEMA_VERSION = "queenb.drop.v1"
REPO_SCHEMA = Path(__file__).resolve().parents[3] / "contracts" / "queenb-drop.v1.schema.json"
REPO_CONTRACTS = REPO_SCHEMA.parent
SECRETISH = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk|ghp|gho|xox[abp])[-_][A-Za-z0-9]{16,}|"
                       r"\bAKIA[0-9A-Z]{16}\b|\b[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b")
FORBIDDEN_KEY_IDS = {"k1", "k2"}


class Refused(Exception):
    pass


def jcs(value) -> str:
    """RFC 8785 for this payload shape (strings, ints, bools, null, arrays, objects)."""
    if isinstance(value, float):
        raise Refused("floats are not allowed in a drop payload")
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k])
                              for k in sorted(value, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text or ""):
        raise Refused("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def preimage(env: dict) -> bytes:
    e, s, r = env["epoch_binding"], env["seat_attestation"], env["routing"]
    parts = [SCHEMA_VERSION, env["payload_sha256"], str(e["seq"]), e["light"], e["iat"],
             s["agent_id"], s["role"], r["sector"], r["target_staging_queue"], str(r["ttl_seconds"])]
    return "|".join(parts).encode("utf-8")


def zp_first_violation(text: str):
    """The shared ZP-01..06 gate (contracts/zp.py + zp-rules.json). Missing gate = stop."""
    if not (REPO_CONTRACTS / "zp.py").is_file():
        raise Refused("ZP gate contracts/zp.py not found; a check that cannot run is a stop")
    sys.path.insert(0, str(REPO_CONTRACTS))
    try:
        import zp
    finally:
        sys.path.pop(0)
    return zp.first_violation(text)


def hygiene(payload: dict) -> None:
    for name, value in (("title", payload["title"]), ("delta_markdown", payload["delta_markdown"]),
                        *((f"evidence_receipts[{i}]", r) for i, r in enumerate(payload["evidence_receipts"]))):
        hit = zp_first_violation(value)
        if hit:
            raise Refused(f"{name} fails {hit[0]}")
    if SECRETISH.search(jcs(payload)):
        raise Refused("payload looks like it contains a credential")


def schema_check(env: dict, schema_path: Path) -> None:
    try:
        import jsonschema
    except ImportError as exc:
        raise Refused("jsonschema is not installed; a check that cannot run is a stop") from exc
    if not schema_path.is_file():
        raise Refused(f"schema not found: {schema_path}")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(env), key=lambda e: list(e.path))
    if errors:
        e = errors[0]
        raise Refused(f"schema: {'/'.join(map(str, e.path)) or '(root)'}: {e.message[:160]}")


def load_signer():
    path = os.environ.get("DROP_SIGNING_KEY_FILE")
    if not path:
        raise SystemExit("config: set DROP_SIGNING_KEY_FILE to a PEM Ed25519 private key")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError as exc:
        raise SystemExit("config: install cryptography to sign") from exc
    try:
        key = load_pem_private_key(Path(path).read_bytes(), password=None)
    except Exception:  # noqa: BLE001 - never echo key material or parser detail
        raise SystemExit("config: signing key could not be loaded") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("config: signing key is not Ed25519")
    return key


def verify_envelope(env: dict, public_key: bytes, schema_path: Path) -> dict:
    schema_check(env, schema_path)
    digest = hashlib.sha256(jcs(env["draft_payload"]).encode("utf-8")).hexdigest()
    if env["payload_sha256"] != digest:
        raise Refused("payload_sha256 does not match the JCS payload")
    if env["drop_id"] != digest[:12]:
        raise Refused("drop_id is not payload_sha256[:12]")
    seat = env["seat_attestation"]
    if seat["sig_alg"] != "ed25519":
        raise Refused("unsigned drop (sig_alg none) is not accepted by this skill")
    if seat["key_id"].lower() in FORBIDDEN_KEY_IDS:
        raise Refused("chart keys k1/k2 must not sign drops")
    hygiene(env["draft_payload"])
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if len(public_key) != 32:
        raise Refused("public key must be 32 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(b64u_decode(seat["signature"]), preimage(env))
    except InvalidSignature as exc:
        raise Refused("signature does not verify") from exc
    return {"drop_id": env["drop_id"], "payload_sha256": digest, "key_id": seat["key_id"]}


def build(args) -> dict:
    payload = json.loads(Path(args.payload).read_text(encoding="utf-8"))
    if args.key_id.lower() in FORBIDDEN_KEY_IDS:
        raise Refused("chart keys k1/k2 must not sign drops")
    hygiene(payload)
    digest = hashlib.sha256(jcs(payload).encode("utf-8")).hexdigest()
    iat = args.iat or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    env = {
        "schema_version": SCHEMA_VERSION,
        "drop_id": digest[:12],
        "payload_sha256": digest,
        "epoch_binding": {"seq": args.seq, "light": args.light, "iat": iat, "max_beacon_lag": 3},
        "seat_attestation": {"agent_id": args.agent_id, "role": args.role, "model_seat": args.model_seat,
                             "auth_mode": "ed25519", "sig_alg": "ed25519", "key_id": args.key_id,
                             "signature": "A" * 86},
        "routing": {"sector": "queenb", "target_staging_queue": args.queue,
                    "linear_ref": args.linear_ref, "ttl_seconds": args.ttl},
        "draft_payload": payload,
        "hygiene_assertions": {"zero_html_entities": True, "zero_placeholders": True,
                               "zero_pii_or_secrets": True, "data_only_inert": True},
    }
    key = load_signer()
    env["seat_attestation"]["signature"] = b64u(key.sign(preimage(env)))
    pub = key.public_key().public_bytes_raw()
    receipt = verify_envelope(env, pub, Path(args.schema))
    raw = (json.dumps(env, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    outbox = Path(args.outbox)
    outbox.mkdir(parents=True, exist_ok=True)
    target = outbox / f"{env['drop_id']}.json"
    if target.exists():
        if target.read_bytes() != raw:
            raise Refused(f"{target.name} exists with different bytes; not overwritten")
        receipt["written"] = "unchanged"
    else:
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, target)
        receipt["written"] = "new"
    receipt.update(path=str(target), bytes=len(raw), file_sha256_12=hashlib.sha256(raw).hexdigest()[:12],
                   public_key=b64u(pub), status="WRITTEN")
    return receipt


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="queenb.drop.v1 signed envelope writer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    for name in ("--payload", "--light", "--agent-id", "--role", "--model-seat", "--key-id", "--queue"):
        b.add_argument(name, required=True)
    b.add_argument("--seq", type=int, required=True)
    b.add_argument("--ttl", type=int, default=604800)
    b.add_argument("--linear-ref", default=None)
    b.add_argument("--iat", default=None)
    b.add_argument("--outbox", default="outbox")
    v = sub.add_parser("verify")
    v.add_argument("envelope")
    v.add_argument("--public-key", required=True)
    for p in (b, v):
        p.add_argument("--schema", default=str(REPO_SCHEMA))
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        if args.cmd == "build":
            out = build(args)
        else:
            env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
            out = dict(verify_envelope(env, b64u_decode(args.public_key), Path(args.schema)), status="VERIFIED")
    except Refused as exc:
        print(json.dumps({"status": "REFUSED", "reason": str(exc)}, sort_keys=True))
        return 1
    except (KeyError, TypeError, ValueError) as exc:
        print(json.dumps({"status": "REFUSED", "reason": f"malformed input: {type(exc).__name__}"}, sort_keys=True))
        return 1
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
