"""Integration check that an untrusted caller cannot forge the KEMTLS proxy header.

Set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 to contact a running local server.
This test intentionally sends no proxy token and must receive HTTP 403.
"""
import os
import pytest
import requests


@pytest.mark.skipif(
    os.environ.get("QUANTUMSHIELD_RUN_INTEGRATION_TESTS") != "1",
    reason="set QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1 to run against a live server",
)
def test_forged_kemtls_session_header_is_rejected():
    port = os.environ.get("QUANTUMSHIELD_TEST_HTTP_PORT", "9000")
    response = requests.post(
        f"http://127.0.0.1:{port}/oidc/authorize",
        json={"client_id": "tcp_test_client", "response_type": "code"},
        headers={"X-KEMTLS-Session": "true"},
        timeout=5,
    )
    assert response.status_code == 403
