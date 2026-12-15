import sys
from types import SimpleNamespace

import pytest

from kemtls_http_adapter import KEMTLSSession


@pytest.fixture
def harness(monkeypatch):
    calls = {"decap": 0, "verify": 0, "verify_result": True}
    trusted_key = b"\x10" * 64

    class FakeKEM:
        def generate_keypair(self):
            return b"\x01" * 64

        def decap_secret(self, ciphertext):
            calls["decap"] += 1
            return b"\x02" * 32

    class FakeSignature:
        def verify(self, message, signature, public_key):
            calls["verify"] += 1
            return calls["verify_result"]

    fake_oqs = SimpleNamespace(
        KeyEncapsulation=lambda algorithm: FakeKEM(),
        Signature=lambda algorithm: FakeSignature(),
    )
    monkeypatch.setitem(sys.modules, "oqs", fake_oqs)
    monkeypatch.setenv("QUANTUMSHIELD_SERVER_SIG_PK_HEX", trusted_key.hex())

    payload = {
        "success": True,
        "session_id": "test-session",
        "kem_ciphertext": (b"\x22" * 64).hex(),
        "sig_pk_hex": trusted_key.hex(),
        "signature_hex": (b"\x33" * 16).hex(),
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return dict(payload)

    class FakeHTTP:
        def post(self, *args, **kwargs):
            return FakeResponse()

    session = KEMTLSSession("https://example.invalid")
    session._http = FakeHTTP()

    return session, payload, calls


@pytest.mark.parametrize("field", ["sig_pk_hex", "signature_hex"])
def test_missing_server_authentication_field_is_rejected(harness, field):
    session, payload, calls = harness
    del payload[field]

    with pytest.raises(RuntimeError, match="missing server"):
        session.establish()

    assert calls["decap"] == 0


def test_substituted_server_signing_key_is_rejected(harness):
    session, payload, calls = harness
    payload["sig_pk_hex"] = (b"\xff" * 64).hex()

    with pytest.raises(RuntimeError, match="does not match the trusted key"):
        session.establish()

    assert calls["verify"] == 0
    assert calls["decap"] == 0


def test_invalid_server_signature_is_rejected_before_decapsulation(harness):
    session, payload, calls = harness
    calls["verify_result"] = False

    with pytest.raises(RuntimeError, match="invalid server signature"):
        session.establish()

    assert calls["verify"] == 1
    assert calls["decap"] == 0


def test_valid_pinned_server_signature_allows_session_establishment(harness):
    session, payload, calls = harness

    result = session.establish()

    assert result["session_id"] == "test-session"
    assert calls["verify"] == 1
    assert calls["decap"] == 1
    assert session.channel is not None