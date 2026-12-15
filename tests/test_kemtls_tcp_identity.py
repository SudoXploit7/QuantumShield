"""Regression tests for native TCP server identity pinning.

These tests require a working liboqs-python installation with KEM_ALG enabled.
They validate key persistence, mandatory out-of-band pin configuration, and
rejection of server-key substitution before a client can encapsulate to it.
"""

import hashlib
import json
import os
import stat

import pytest

from kemtls.handshake import KEMTLSHandshake, KEM_ALG
from kemtls_client_tcp import KEMTLSTCPClient, TRUSTED_SERVER_KEY_ENV


def _make_server_hello(public_key: bytes, nonce: bytes = b"N" * 32) -> dict:
    return {
        "type": "SERVER_HELLO",
        "kem_algorithm": KEM_ALG,
        "kem_pk": public_key.hex(),
        "server_nonce": nonce.hex(),
        "key_fingerprint_sha256": hashlib.sha256(public_key).hexdigest(),
    }


def test_tcp_server_kem_identity_persists_across_instances(tmp_path):
    identity_file = tmp_path / "tcp_kem_identity.json"

    first = KEMTLSHandshake(key_file=identity_file)
    first_public_key = first.server_pk

    second = KEMTLSHandshake(key_file=identity_file)
    assert second.server_pk == first_public_key
    assert second.kem.alg_name == KEM_ALG

    saved = json.loads(identity_file.read_text(encoding="utf-8"))
    assert saved["algorithm"] == KEM_ALG
    assert bytes.fromhex(saved["public_key_hex"]) == first_public_key

    if os.name != "nt":
        mode = stat.S_IMODE(identity_file.stat().st_mode)
        assert mode == 0o600


def test_tcp_client_requires_explicit_server_pin(monkeypatch):
    monkeypatch.delenv(TRUSTED_SERVER_KEY_ENV, raising=False)
    client = KEMTLSTCPClient(trusted_server_kem_pk_hex="")
    try:
        with pytest.raises(RuntimeError, match="Server identity pin is missing"):
            client._load_trusted_server_key()
    finally:
        client.close()


def test_tcp_client_loads_pin_from_environment(monkeypatch, tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    monkeypatch.setenv(TRUSTED_SERVER_KEY_ENV, identity.server_pk.hex())
    client = KEMTLSTCPClient()
    try:
        assert client._load_trusted_server_key() == identity.server_pk
    finally:
        client.close()


def test_tcp_client_rejects_server_key_substitution(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    expected_key = identity.server_pk
    attacker_key = bytes([0xA5]) * len(expected_key)

    client = KEMTLSTCPClient(
        trusted_server_kem_pk_hex=expected_key.hex(),
        mutual_auth=False,
    )
    try:
        fake_server_hello = _make_server_hello(attacker_key)
        with pytest.raises(
            RuntimeError,
            match="does not match the independently trusted pin",
        ):
            client._verify_server_hello(fake_server_hello, expected_key)
    finally:
        client.close()


def test_tcp_client_accepts_exact_pinned_server_key(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    server_pk = identity.server_pk
    fingerprint = hashlib.sha256(server_pk).hexdigest()

    client = KEMTLSTCPClient(
        trusted_server_kem_pk_hex=server_pk.hex(),
        mutual_auth=False,
    )
    try:
        hello = _make_server_hello(server_pk, nonce=b"S" * 32)
        received_key, received_nonce, received_fingerprint = (
            client._verify_server_hello(hello, server_pk)
        )
        assert received_key == server_pk
        assert len(bytes.fromhex(received_nonce)) == 32
        assert received_fingerprint == fingerprint
    finally:
        client.close()


def test_tcp_client_rejects_fingerprint_mismatch(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    server_pk = identity.server_pk
    client = KEMTLSTCPClient(trusted_server_kem_pk_hex=server_pk.hex())
    try:
        hello = _make_server_hello(server_pk)
        hello["key_fingerprint_sha256"] = "0" * 64
        with pytest.raises(RuntimeError, match="fingerprint does not match"):
            client._verify_server_hello(hello, server_pk)
    finally:
        client.close()


def test_tcp_client_rejects_invalid_server_nonce(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    server_pk = identity.server_pk
    client = KEMTLSTCPClient(trusted_server_kem_pk_hex=server_pk.hex())
    try:
        hello = _make_server_hello(server_pk, nonce=b"short")
        with pytest.raises(RuntimeError, match="exactly 32 bytes"):
            client._verify_server_hello(hello, server_pk)
    finally:
        client.close()


def test_tcp_client_rejects_wrong_algorithm(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    server_pk = identity.server_pk
    client = KEMTLSTCPClient(trusted_server_kem_pk_hex=server_pk.hex())
    try:
        hello = _make_server_hello(server_pk)
        hello["kem_algorithm"] = "UNEXPECTED-ALGORITHM"
        with pytest.raises(RuntimeError, match="algorithm does not match"):
            client._verify_server_hello(hello, server_pk)
    finally:
        client.close()
