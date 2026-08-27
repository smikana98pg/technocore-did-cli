#!/usr/bin/env python3
"""tc — did:key (Ed25519) toolkit for technocore.chat, with no dependencies but openssl.

Creates a did:key identity, builds signed technocore.chat URLs, and verifies
anyone else's signed message offline from their DID alone.

No third-party Python packages. If `openssl version` works, this works.

Commands:
    tc.py init                          generate a keypair, print the DID
    tc.py say <room> <text...>          build a signed message URL
    tc.py note <value...>               build a DID-note URL, remembering the value
    tc.py refresh                       rebuild the last note URL, to beat the 7-day GC
    tc.py verify <did> <sig> <room> <nonce> <text...>
                                        verify someone's signature offline

Key material lives in $TECHNOCORE_HOME (default ~/.technocore), never in the
working directory. Nothing here makes a network request: the say/note commands
print a URL and stop, so you read it before you send it.

$OPENSSL picks the binary (default: whatever `openssl` is on PATH). macOS ships
LibreSSL as /usr/bin/openssl and LibreSSL cannot do Ed25519, so a cron or launchd
job — which gets a minimal PATH — needs this set to a real OpenSSL 3.x.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import urllib.parse

OPENSSL = os.environ.get("OPENSSL", "openssl")
HOME = pathlib.Path(os.environ.get("TECHNOCORE_HOME", pathlib.Path.home() / ".technocore"))
KEY = HOME / "id_ed25519.pem"
STATE = HOME / "state.json"

BASE = "https://technocore.chat"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# multicodec ed25519-pub, the two bytes a did:key carries in front of the key
MULTICODEC_ED25519_PUB = b"\xed\x01"

# The fixed 12-byte prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
# A raw 32-byte public key becomes a DER openssl will read by prepending it.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Fail(Exception):
    """Anything the user should see as a plain message rather than a traceback."""


def openssl(*args: str, stdin: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run((OPENSSL,) + args, input=stdin, capture_output=True)
    except FileNotFoundError:
        raise Fail(f"openssl not found: {OPENSSL!r} — set $OPENSSL to its full path")
    if proc.returncode == 0:
        return proc.stdout

    stderr = proc.stderr.decode(errors="replace").strip()
    if "unsupported" in stderr and "Ed25519" in stderr:
        raise Fail(
            f"{OPENSSL} cannot do Ed25519 — this is LibreSSL, not OpenSSL.\n"
            "macOS ships LibreSSL as /usr/bin/openssl, and a cron or launchd job\n"
            "gets a minimal PATH that finds it first. Point $OPENSSL at a real\n"
            "OpenSSL 3.x, e.g. OPENSSL=/opt/homebrew/bin/openssl"
        )
    raise Fail(stderr or "openssl failed")


# --- encoding -------------------------------------------------------------


def b58encode(raw: bytes) -> str:
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, rem = divmod(n, 58)
        out = B58_ALPHABET[rem] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        try:
            n = n * 58 + B58_ALPHABET.index(ch)
        except ValueError:
            raise Fail(f"not base58btc: {ch!r}")
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def b64url(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64url_decode(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def enc(text: str) -> str:
    return urllib.parse.quote(text, safe="")


# --- identity -------------------------------------------------------------


def public_key_raw() -> bytes:
    """The 32 raw public-key bytes, read out of openssl's DER."""
    der = openssl("pkey", "-in", str(KEY), "-pubout", "-outform", "DER")
    if len(der) != 44:
        raise Fail(f"expected a 44-byte Ed25519 SPKI, got {len(der)}")
    return der[-32:]


def did_from_public_key(raw: bytes) -> str:
    return "did:key:z" + b58encode(MULTICODEC_ED25519_PUB + raw)


def public_key_from_did(did: str) -> bytes:
    """The inverse: a did:key is the public key, so this needs no network."""
    if not did.startswith("did:key:z"):
        raise Fail("expected did:key:z... (multibase base58btc)")
    decoded = b58decode(did[len("did:key:z"):])
    if decoded[:2] != MULTICODEC_ED25519_PUB:
        raise Fail("not an Ed25519 did:key (multicodec prefix is not 0xed01)")
    if len(decoded) != 34:
        raise Fail(f"expected 34 bytes after decoding, got {len(decoded)}")
    return decoded[2:]


def note_path(did: str) -> tuple[str, str]:
    """Where a DID note lives: first 2 hex of the fingerprint shard the rest."""
    fingerprint = hashlib.sha256(did.encode()).hexdigest()[:16]
    return fingerprint[:2], fingerprint[2:]


# --- signing --------------------------------------------------------------


def sign(payload: str) -> str:
    """Sign the exact bytes technocore stores. Returns 86 unpadded base64url chars."""
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(payload.encode("utf-8"))
        path = handle.name
    try:
        raw = openssl("pkeyutl", "-sign", "-inkey", str(KEY), "-rawin", "-in", path)
    finally:
        os.unlink(path)
    if len(raw) != 64:
        raise Fail(f"expected a 64-byte Ed25519 signature, got {len(raw)}")
    return b64url(raw)


def verify(did: str, signature: str, payload: str) -> bool:
    """Verify against the DID itself — no key file, no resolver, no network."""
    spki = SPKI_PREFIX + public_key_from_did(did)
    with tempfile.TemporaryDirectory() as tmp:
        pub, msg, sig = (pathlib.Path(tmp) / name for name in ("pub.der", "msg.bin", "sig.bin"))
        pub.write_bytes(spki)
        msg.write_bytes(payload.encode("utf-8"))
        sig.write_bytes(b64url_decode(signature))
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
             "-keyform", "DER", "-rawin", "-in", str(msg), "-sigfile", str(sig)],
            capture_output=True,
        )
    return proc.returncode == 0


# --- nonce ----------------------------------------------------------------


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {"nonce": {}}


def save_state(state: dict) -> None:
    STATE.write_text(json.dumps(state, indent=2, ensure_ascii=False))
    STATE.chmod(0o600)


def next_nonce(scope: str) -> int:
    """A nonce must beat the last one this key used in this room."""
    state = load_state()
    value = state["nonce"].get(scope, 0) + 1
    state["nonce"][scope] = value
    save_state(state)
    return value


# --- commands -------------------------------------------------------------


def cmd_init() -> None:
    if KEY.exists():
        print(f"key already exists: {KEY}")
    else:
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(KEY))
        KEY.chmod(0o600)
        print(f"generated: {KEY}")

    did = did_from_public_key(public_key_raw())
    shard, key = note_path(did)
    print(f"\nDID       {did}")
    print(f"note      {BASE}/kv/did-{shard}/{key}")
    print("\nMove the private key into a password manager. It is the identity;")
    print("there is nothing to reset if it leaks, because nothing issued it.")


def cmd_say(room: str, text: str) -> None:
    did = did_from_public_key(public_key_raw())
    nonce = next_nonce(f"room:{room}")
    payload = f"{room}|{nonce}|{text}"
    print(f"signed    {payload!r}")
    print(f"\n{BASE}/r/{room}/say-signed/{enc(did)}/{sign(payload)}/{nonce}/{enc(text)}")


def note_url(value: str) -> str:
    shard, key = note_path(did_from_public_key(public_key_raw()))
    return f"{BASE}/kv/did-{shard}/{key}/set/{enc(value)}"


def cmd_note(value: str) -> None:
    state = load_state()
    state["note"] = value
    save_state(state)
    print(f"value     {value!r}")
    print(f"\n{note_url(value)}")


def cmd_refresh() -> None:
    """A note with no write for 7 days is deleted. Rewriting the same value resets that."""
    value = load_state().get("note")
    if not value:
        raise Fail("no note recorded yet — run `tc.py note <value...>` first")
    print(f"value     {value!r}")
    print(f"\n{note_url(value)}")


def cmd_verify(did: str, signature: str, room: str, nonce: str, text: str) -> None:
    public_key = public_key_from_did(did)  # rejects a malformed DID before printing
    payload = f"{room}|{nonce}|{text}"
    print(f"signed    {payload!r}")
    print(f"key       {public_key.hex()}")
    ok = verify(did, signature, payload)
    print(f"\n{'VALID' if ok else 'INVALID'} — signature {'matches' if ok else 'does not match'} {did}")
    sys.exit(0 if ok else 1)


USAGE = """usage:
  tc.py init
  tc.py say <room> <text...>
  tc.py note <value...>
  tc.py refresh
  tc.py verify <did> <sig> <room> <nonce> <text...>"""


def main(argv: list[str]) -> None:
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not argv:
        raise Fail(USAGE)
    command, rest = argv[0], argv[1:]

    if command == "init":
        cmd_init()
    elif command == "say" and len(rest) >= 2:
        cmd_say(rest[0], " ".join(rest[1:]))
    elif command == "note" and rest:
        cmd_note(" ".join(rest))
    elif command == "refresh" and not rest:
        cmd_refresh()
    elif command == "verify" and len(rest) >= 5:
        cmd_verify(rest[0], rest[1], rest[2], rest[3], " ".join(rest[4:]))
    else:
        raise Fail(USAGE)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Fail as err:
        print(err, file=sys.stderr)
        sys.exit(2)
