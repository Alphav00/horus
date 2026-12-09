#!/usr/bin/env python3
"""mint_gate_key.py: mint the Ed25519 key the Worker uses to sign gate-zp-macro envelopes.

Chi chose a new Worker signing key on 2026-12-09. Run on bld-golden as root:

    python3 /opt/bld-golden/horus/signer/mint_gate_key.py --dry-run   # writes nothing
    python3 /opt/bld-golden/horus/signer/mint_gate_key.py             # mints for real

What it does:
  1. Refuses if the vault slot or the public key file already exists. It never replaces a key.
  2. Makes a new Ed25519 key in memory.
  3. Stores the private key (PKCS8 PEM, base64) in the sops vault slot HORUS_GATE_ED25519_PEM_B64,
     read from stdin so it never appears on a command line. It backs up the encrypted vault first
     and restores it if anything fails.
  4. Decrypts the vault again and checks the stored slot gives the same public key.
  5. Writes GATE.pub (raw 32 bytes, base64url, the same format as K1.pub) and GATE.pub.pem.
  6. Prints ONLY the public key and its sha256_12. Send Chi's thread that line, nothing else.

It does not upload anything to Cloudflare. Setting the Worker secret is part of the deploy.
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE = os.environ.get("HORUS_BASE", "/opt/bld-golden/horus")
VAULT = os.environ.get("HORUS_VAULT", "/opt/bld-golden/secrets/stack.env.sops")
SLOT = "HORUS_GATE_ED25519_PEM_B64"
PUB = os.path.join(BASE, "GATE.pub")
PUB_PEM = os.path.join(BASE, "GATE.pub.pem")
SOPS_ENV = dict(os.environ, HOME=os.environ.get("HORUS_SOPS_HOME", "/root"))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def vault_slots() -> dict:
    out = subprocess.run(
        ["sops", "-d", "--input-type", "dotenv", "--output-type", "dotenv", VAULT],
        capture_output=True, text=True, check=True, env=SOPS_ENV,
    ).stdout
    slots = {}
    for line in out.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            slots[key] = value.strip().strip('"')
    return slots


def restore(backup: str):
    """Put the encrypted vault back atomically: copy to a temp file beside it, then os.replace."""
    tmp = f"{VAULT}.restore-{os.getpid()}"
    shutil.copy2(backup, tmp)
    os.replace(tmp, VAULT)


def fail(msg: str, code: int = 1):
    print("ABORT:", msg, file=sys.stderr)
    sys.exit(code)


def main(argv) -> int:
    dry = "--dry-run" in argv
    if os.path.exists(PUB) or os.path.exists(PUB_PEM):
        fail(f"{PUB} or {PUB_PEM} already exists; this script never replaces a key", 3)
    if not dry:
        if os.geteuid() != 0:
            fail("run as root on bld-golden (the vault and signer files are root-owned)")
        if vault_slots().get(SLOT):
            fail(f"vault slot {SLOT} is already set; this script never replaces a key", 3)

    key = Ed25519PrivateKey.generate()
    pub_raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b64u = b64u(pub_raw)
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    priv_pem_b64 = base64.b64encode(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )).decode("ascii")
    assert len(pub_b64u) == 43

    if dry:
        print(f"DRY RUN: would store {SLOT} in {VAULT} and write {PUB}, {PUB_PEM}")
        print(f"DRY RUN: sample public key shape {len(pub_b64u)} chars (this key is thrown away)")
        return 0

    backup = f"{VAULT}.bak-{int(time.time())}"
    shutil.copy2(VAULT, backup)  # still encrypted; restore point
    try:
        subprocess.run(
            ["sops", "set", "--input-type", "dotenv", "--output-type", "dotenv", "--value-stdin", VAULT, f'["{SLOT}"]'],
            input=f'"{priv_pem_b64}"', text=True, capture_output=True, check=True, env=SOPS_ENV,
        )
        stored = vault_slots().get(SLOT, "")
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        got = load_pem_private_key(base64.b64decode(stored), None).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if got != pub_raw:
            raise RuntimeError("vault slot does not round-trip to the new public key")
    except BaseException as exc:  # includes Ctrl-C: restore the encrypted vault exactly as it was
        restore(backup)
        detail = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) and exc.stderr else type(exc).__name__
        fail(f"could not store the key in the vault ({detail}); vault restored from {backup}. "
             f"Nothing was written. If your sops cannot 'set' dotenv files, tell the thread.")
    del priv_pem_b64, key

    old_umask = os.umask(0o022)
    try:
        with open(PUB, "x", encoding="ascii") as fh:
            fh.write(pub_b64u + "\n")
        with open(PUB_PEM, "xb") as fh:
            fh.write(pub_pem)
    except BaseException as exc:
        for path in (PUB, PUB_PEM):
            if os.path.exists(path):
                os.remove(path)
        restore(backup)
        fail(f"could not write the public key files ({type(exc).__name__}); removed them and restored "
             f"the vault from {backup}, so the slot is empty again. Fix the cause and run again.")
    finally:
        os.umask(old_umask)

    with open(PUB, "rb") as fh:
        pub_file = fh.read()
    print(f"MINTED key_id=g1 pubkey={pub_b64u} GATE.pub sha256_12={hashlib.sha256(pub_file).hexdigest()[:12]} bytes={len(pub_file)}")
    print(f"Encrypted vault backup kept at {backup}; delete it once you are happy.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
