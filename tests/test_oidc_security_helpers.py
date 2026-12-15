import time

from web_demo.oidc_security import (
    create_pkce_pair,
    validate_authorization_request,
    validate_code_redemption,
    reserve_nonce_once,
)

CLIENTS = {
    "cli": {"redirect_uris": set()},
    "web": {"redirect_uris": {"https://example.test/callback"}},
}


def _auth_entry(client_id="cli", redirect_uri=""):
    verifier, challenge = create_pkce_pair()
    entry = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "created_at": time.time(),
    }
    request = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    return entry, request


def test_pkce_pair_is_valid():
    verifier, challenge = create_pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert len(challenge) == 43
    assert validate_authorization_request(CLIENTS, "cli", "", challenge, "S256") is None


def test_unknown_client_rejected():
    verifier, challenge = create_pkce_pair()
    assert "not registered" in validate_authorization_request(
        CLIENTS, "unknown", "", challenge, "S256"
    )


def test_unregistered_redirect_rejected():
    verifier, challenge = create_pkce_pair()
    assert "not registered" in validate_authorization_request(
        CLIENTS, "web", "https://evil.test/callback", challenge, "S256"
    )


def test_programmatic_client_rejects_redirect():
    verifier, challenge = create_pkce_pair()
    assert "does not accept" in validate_authorization_request(
        CLIENTS, "cli", "https://example.test/callback", challenge, "S256"
    )


def test_token_redemption_requires_same_client_redirect_and_verifier():
    entry, request = _auth_entry("web", "https://example.test/callback")
    assert validate_code_redemption(entry, request) is None

    wrong_client = dict(request, client_id="attacker")
    assert "client_id" in validate_code_redemption(entry, wrong_client)

    wrong_redirect = dict(request, redirect_uri="https://evil.test/callback")
    assert "redirect_uri" in validate_code_redemption(entry, wrong_redirect)

    wrong_verifier = dict(request, code_verifier="A" * 64)
    assert "PKCE" in validate_code_redemption(entry, wrong_verifier)


def test_expired_or_future_code_rejected():
    entry, request = _auth_entry()
    entry["created_at"] = time.time() - 301
    assert "expired" in validate_code_redemption(entry, request)
    entry["created_at"] = time.time() + 10
    assert "expired" in validate_code_redemption(entry, request)


def test_nonce_reservation_is_single_use_and_expires():
    store = {}
    assert reserve_nonce_once(store, "client-nonce-001", now=100.0, lifetime_seconds=60)
    assert not reserve_nonce_once(store, "client-nonce-001", now=120.0, lifetime_seconds=60)
    assert reserve_nonce_once(store, "client-nonce-001", now=161.0, lifetime_seconds=60)


def test_invalid_nonce_reservation_is_rejected():
    store = {}
    assert not reserve_nonce_once(store, "", now=100.0)
    assert not reserve_nonce_once(store, "x" * 257, now=100.0)
    assert not reserve_nonce_once(store, "valid-nonce", now=float("nan"))
