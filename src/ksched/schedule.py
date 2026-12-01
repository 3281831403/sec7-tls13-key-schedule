"""TLS 1.3 key schedule with the labelled HKDF construction.

Every secret is derived with HKDF-Expand-Label: a two byte output length, a
one byte label length, the ``tls13 `` prefixed label, a one byte context
length and the context itself.  The handshake and master secrets are extracted
with salts that are themselves derived through the ``derived`` label.
"""

from __future__ import annotations

import hashlib
import hmac

HASH_LEN = 32
KEY_LEN = 16
IV_LEN = 12
PREFIX = b"tls13"
_ERROR = "invalid key schedule input"


def _hmac(key, data):
    return hmac.new(bytes(key), bytes(data), hashlib.sha256).digest()


def hkdf_extract(salt, ikm):
    """HMAC based extract step."""
    return _hmac(salt, ikm)


def hkdf_expand(secret, info, length):
    """HMAC based expand step, one byte counter starting at one."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(_ERROR)
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        if counter > 0xFF:
            raise ValueError(_ERROR)
        block = _hmac(secret, block + bytes(info) + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def expand_label(secret, label, context, length):
    """HKDF-Expand-Label with the TLS 1.3 label prefix."""
    if not isinstance(label, (bytes, bytearray)) or not isinstance(
        context, (bytes, bytearray)
    ):
        raise ValueError(_ERROR)
    full = PREFIX + b" " + bytes(label)
    info = (
        int(length).to_bytes(2, "big")
        + len(full).to_bytes(1, "big")
        + full
        + len(context).to_bytes(1, "big")
        + bytes(context)
    )
    return hkdf_expand(secret, info, length)


def derive_secret(secret, label, transcript_hash):
    """Expand a secret with the transcript hash as its context."""
    if not isinstance(transcript_hash, (bytes, bytearray)):
        raise ValueError(_ERROR)
    digest = bytes(transcript_hash)
    if len(digest) != HASH_LEN:
        raise ValueError(_ERROR)
    return expand_label(secret, label, digest, HASH_LEN)


def early_secret(psk):
    """Extract the early secret with a zero filled salt."""
    if not isinstance(psk, (bytes, bytearray)) or not psk:
        raise ValueError(_ERROR)
    return hkdf_extract(bytes(HASH_LEN), bytes(psk))


def handshake_secret(early, shared):
    """Extract the handshake secret with the derived early salt."""
    if not isinstance(shared, (bytes, bytearray)) or not shared:
        raise ValueError(_ERROR)
    empty = hashlib.sha256(b"").digest()
    salt = derive_secret(early, b"derived", empty)
    return hkdf_extract(salt, bytes(shared))


def master_secret(handshake):
    """Extract the master secret with the derived handshake salt."""
    empty = hashlib.sha256(b"").digest()
    salt = derive_secret(handshake, b"derived", empty)
    return hkdf_extract(salt, bytes(HASH_LEN))


def traffic_keys(secret):
    """Return the AEAD key and IV for one traffic secret."""
    return (
        expand_label(secret, b"key", b"", KEY_LEN),
        expand_label(secret, b"iv", b"", IV_LEN),
    )


def finished_key(secret):
    """Expand the finished key used for the handshake MAC."""
    return expand_label(secret, b"finished", b"", HASH_LEN)


def update_traffic_secret(secret):
    """Ratchet one application traffic secret forwards."""
    return expand_label(secret, b"traffic upd", b"", HASH_LEN)


def run_key_schedule(psk, shared, transcript):
    """Run early, handshake, master and application stages in order."""
    stages = []
    early = early_secret(psk)
    stages.append("early")
    handshake = handshake_secret(early, shared)
    stages.append("handshake")
    master = master_secret(handshake)
    stages.append("master")
    client_handshake = derive_secret(handshake, b"c hs traffic", transcript)
    server_handshake = derive_secret(handshake, b"s hs traffic", transcript)
    client_application = derive_secret(master, b"c ap traffic", transcript)
    server_application = derive_secret(master, b"s ap traffic", transcript)
    stages.append("application")
    return {
        "stages": stages,
        "early": early,
        "handshake": handshake,
        "master": master,
        "client_handshake": client_handshake,
        "server_handshake": server_handshake,
        "client_application": client_application,
        "server_application": server_application,
    }