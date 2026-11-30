"""Public smoke tests for the TLS 1.3 key schedule."""

from __future__ import annotations

import hashlib
import hmac

from ksched import (
    IV_LEN,
    KEY_LEN,
    derive_secret,
    early_secret,
    expand_label,
    finished_key,
    handshake_secret,
    master_secret,
    run_key_schedule,
    traffic_keys,
    update_traffic_secret,
)

PSK = b"\x01" * 32
SHARED = b"\x02" * 32
TRANSCRIPT = hashlib.sha256(b"clienthello").digest()
OTHER = hashlib.sha256(b"clienthello2").digest()
EMPTY = hashlib.sha256(b"").digest()


def ref_expand(secret: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def ref_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = (
        length.to_bytes(2, "big")
        + bytes([len(full)])
        + full
        + bytes([len(context)])
        + context
    )
    return ref_expand(secret, info, length)


def ref_derive(secret: bytes, label: bytes, transcript: bytes) -> bytes:
    return ref_label(secret, label, transcript, 32)


def ref_early(psk: bytes) -> bytes:
    return hmac.new(bytes(32), psk, hashlib.sha256).digest()


def ref_handshake(early: bytes, shared: bytes) -> bytes:
    salt = ref_derive(early, b"derived", EMPTY)
    return hmac.new(salt, shared, hashlib.sha256).digest()


def ref_master(handshake: bytes) -> bytes:
    salt = ref_derive(handshake, b"derived", EMPTY)
    return hmac.new(salt, bytes(32), hashlib.sha256).digest()


def test_label_expansion_known_answer() -> None:
    secret = b"\x03" * 32
    assert expand_label(secret, b"label", b"ctx", 32) == ref_label(
        secret, b"label", b"ctx", 32
    )
    assert len(expand_label(secret, b"label", b"ctx", 48)) == 48
    assert expand_label(secret, b"label", b"ctx", 32) != ref_label(
        secret, b"other", b"ctx", 32
    )
    assert expand_label(secret, b"label", b"ctx", 32) != ref_label(
        secret, b"label", b"other", 32
    )


def test_derived_secrets_bind_the_transcript() -> None:
    early = early_secret(PSK)
    assert derive_secret(early, b"c hs traffic", TRANSCRIPT) == ref_derive(
        early, b"c hs traffic", TRANSCRIPT
    )
    assert derive_secret(early, b"c hs traffic", TRANSCRIPT) != derive_secret(
        early, b"c hs traffic", OTHER
    )
    assert derive_secret(early, b"c hs traffic", TRANSCRIPT) != derive_secret(
        early, b"c hs traffic", EMPTY
    )


def test_handshake_and_master_secret_salts_are_derived() -> None:
    early = early_secret(PSK)
    assert early == ref_early(PSK)
    handshake = handshake_secret(early, SHARED)
    assert handshake == ref_handshake(early, SHARED)
    assert handshake != hmac.new(early, SHARED, hashlib.sha256).digest()
    master = master_secret(handshake)
    assert master == ref_master(handshake)
    assert master != hmac.new(handshake, bytes(32), hashlib.sha256).digest()
    assert master != handshake


def test_traffic_keys_and_finished_key_sizes() -> None:
    secret = b"\x04" * 32
    key, iv = traffic_keys(secret)
    assert len(key) == KEY_LEN == 16
    assert len(iv) == IV_LEN == 12
    assert key == ref_label(secret, b"key", b"", 16)
    assert iv == ref_label(secret, b"iv", b"", 12)
    assert finished_key(secret) == ref_label(secret, b"finished", b"", 32)
    assert len(finished_key(secret)) == 32


def test_application_secrets_and_key_update() -> None:
    secret = b"\x05" * 32
    assert update_traffic_secret(secret) == ref_label(secret, b"traffic upd", b"", 32)
    assert update_traffic_secret(secret) != secret
    result = run_key_schedule(PSK, SHARED, TRANSCRIPT)
    assert result["stages"] == ["early", "handshake", "master", "application"]
    master = ref_master(ref_handshake(ref_early(PSK), SHARED))
    assert result["client_application"] == ref_derive(master, b"c ap traffic", TRANSCRIPT)
    assert result["server_application"] == ref_derive(master, b"s ap traffic", TRANSCRIPT)
    assert result["client_application"] != result["server_application"]
    assert result["handshake"] == ref_handshake(ref_early(PSK), SHARED)