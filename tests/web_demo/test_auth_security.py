"""Opt-in live tests for the current QuantumShield authentication boundary.

These tests do not start services or send requests during import/collection.
Set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 and start the application locally
before running them. They use no default or hard-coded account credentials.
"""
import os
import pytest
import requests

BASE_URL = os.environ.get("QUANTUMSHIELD_TEST_BASE_URL", "http://127.0.0.1:9000").rstrip("/")
RUN_LIVE = os.environ.get("QUANTUMSHIELD_RUN_INTEGRATION_TESTS") == "1"


@pytest.mark.skipif(not RUN_LIVE, reason="set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 for live-server tests")
def test_forged_internal_proxy_headers_are_rejected():
    response = requests.post(
        f"{BASE_URL}/oidc/authorize",
        json={"client_id": "tcp_test_client", "response_type": "code"},
        headers={"X-KEMTLS-Session": "true"},
        timeout=5,
    )
    assert response.status_code == 403


@pytest.mark.skipif(not RUN_LIVE, reason="set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 for live-server tests")
def test_plaintext_browser_credentials_are_rejected():
    response = requests.post(
        f"{BASE_URL}/api/kemtls-tcp-login",
        json={"username": "demo-user", "password": "not-a-real-password"},
        timeout=5,
    )
    assert response.status_code == 400
    assert response.json().get("error") == "plaintext_credentials_disabled"


@pytest.mark.skipif(not RUN_LIVE, reason="set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 for live-server tests")
def test_unauthenticated_dashboard_redirects_to_login():
    response = requests.get(
        f"{BASE_URL}/dashboard", allow_redirects=False, timeout=5
    )
    assert response.status_code in (301, 302, 303, 307, 308)
    assert "login" in response.headers.get("Location", "").lower()
