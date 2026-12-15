"""Regression tests for the native TCP KEM server identity and pinning."""

import json
import os
import stat

import pytest

from kemtls.handshake import KEMTLSHandshake, KEM_ALG
from kemtls_client_tcp import KEMTLSTCPClient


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
    monkeypatch.delenv("QUANTUMSHIELD_TCP_SERVER_KEM_PK_HEX", raising=False)
    client = KEMTLSTCPClient(trusted_server_kem_pk_hex="")
    with pytest.raises(RuntimeError, match="Server identity pin is missing"):
        client._load_trusted_server_key()


def test_tcp_client_rejects_server_key_substitution(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    expected_key = identity.server_pk
    attacker_key = bytes([0xA5]) * len(expected_key)

    client = KEMTLSTCPClient(
        trusted_server_kem_pk_hex=expected_key.hex(),
        mutual_auth=False,
    )
    fake_server_hello = {
        "type": "SERVER_HELLO",
        "kem_algorithm": KEM_ALG,
        "kem_pk": attacker_key.hex(),
        "server_nonce": (b"N" * 32).hex(),
        "key_fingerprint_sha256": __import__("hashlib").sha256(attacker_key).hexdigest(),
    }

    with pytest.raises(RuntimeError, match="does not match the independently trusted pin"):
        client._verify_server_hello(fake_server_hello, expected_key)


def test_tcp_client_accepts_exact_pinned_server_key(tmp_path):
    identity = KEMTLSHandshake(key_file=tmp_path / "identity.json")
    server_pk = identity.server_pk
    fingerprint = __import__("hashlib").sha256(server_pk).hexdigest()

    client = KEMTLSTCPClient(
        trusted_server_kem_pk_hex=server_pk.hex(),
        mutual_auth=False,
    )
    hello = {
        "type": "SERVER_HELLO",
        "kem_algorithm": KEM_ALG,
        "kem_pk": server_pk.hex(),
        "server_nonce": (b"S" * 32).hex(),
        "key_fingerprint_sha256": fingerprint,
    }

    received_key, received_nonce, received_fingerprint = client._verify_server_hello(
        hello, server_pk
    )
    assert received_key == server_pk
    assert len(bytes.fromhex(received_nonce)) == 32
    assert received_fingerprint == fingerprint
