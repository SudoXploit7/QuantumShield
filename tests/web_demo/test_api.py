"""Opt-in integration smoke tests for the QuantumShield dashboard API.

These checks require a running QuantumShield server and an authenticated
Flask session. They are deliberately skipped during ordinary unit-test runs.

To run them:
    export QUANTUMSHIELD_RUN_INTEGRATION_TESTS=1
    export QUANTUMSHIELD_TEST_SESSION_COOKIE='<authenticated Flask session cookie>'
    export QUANTUMSHIELD_BASE_URL='http://127.0.0.1:9000'  # optional
    python -m pytest -v tests/web_demo/test_api.py

Do not commit a real session cookie or credentials to the repository.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import pytest
import requests

BASE_URL = os.environ.get("QUANTUMSHIELD_BASE_URL", "http://127.0.0.1:9000").rstrip("/")
INTEGRATION_FLAG = "QUANTUMSHIELD_RUN_INTEGRATION_TESTS"
SESSION_COOKIE_ENV = "QUANTUMSHIELD_TEST_SESSION_COOKIE"
REQUEST_TIMEOUT = float(os.environ.get("QUANTUMSHIELD_TEST_REQUEST_TIMEOUT", "5"))


def _authenticated_session() -> requests.Session:
    """Return a requests session carrying an explicitly supplied Flask cookie."""
    cookie_value = os.environ.get(SESSION_COOKIE_ENV, "").strip()
    if not cookie_value:
        pytest.fail(
            f"{SESSION_COOKIE_ENV} must contain a valid Flask session cookie "
            "when live integration tests are enabled. Do not put the cookie in Git."
        )

    parsed = urlparse(BASE_URL)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        pytest.fail("QUANTUMSHIELD_BASE_URL must be a valid http:// or https:// URL")

    session = requests.Session()
    # Flask's default session cookie name is 'session'. Store it for the target host.
    session.cookies.set("session", cookie_value, domain=parsed.hostname, path="/")
    return session


def _json_response(response: requests.Response, description: str) -> Any:
    """Assert an HTTP success response and valid JSON body."""
    assert response.status_code == 200, (
        f"{description}: expected HTTP 200, received {response.status_code}; "
        f"body={response.text[:500]!r}"
    )
    try:
        return response.json()
    except ValueError as exc:
        pytest.fail(f"{description}: server did not return valid JSON: {exc}")


def test_api() -> None:
    """Exercise authenticated dashboard API endpoints against a live server."""
    if os.environ.get(INTEGRATION_FLAG) != "1":
        pytest.skip(
            f"Set {INTEGRATION_FLAG}=1 to run live-server integration tests"
        )

    session = _authenticated_session()

    try:
        # Public root is a basic availability check; protected routes below verify
        # that the supplied session is actually authenticated.
        root_response = session.get(f"{BASE_URL}/", timeout=REQUEST_TIMEOUT)
        assert root_response.status_code == 200, (
            f"Dashboard root unavailable: HTTP {root_response.status_code}"
        )

        dashboard_response = session.get(
            f"{BASE_URL}/dashboard", timeout=REQUEST_TIMEOUT, allow_redirects=False
        )
        assert dashboard_response.status_code == 200, (
            "The supplied Flask session is not authenticated or /dashboard is "
            f"unavailable (HTTP {dashboard_response.status_code})"
        )

        tests_response = session.get(
            f"{BASE_URL}/api/tests", timeout=REQUEST_TIMEOUT, allow_redirects=False
        )
        tests_data = _json_response(tests_response, "GET /api/tests")
        assert isinstance(tests_data, list), "GET /api/tests must return a JSON list"
        assert tests_data, "GET /api/tests returned no configured tests"

        state_response = session.get(
            f"{BASE_URL}/api/system/state", timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        state_data = _json_response(state_response, "GET /api/system/state")
        assert isinstance(state_data, dict), "System state must be a JSON object"
        assert "server_status" in state_data, "System state lacks server_status"

        run_response = session.post(
            f"{BASE_URL}/api/tests/test-1/run",
            json={},
            headers={"Content-Type": "application/json"},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        run_data = _json_response(run_response, "POST /api/tests/test-1/run")
        assert isinstance(run_data, dict), "Test-run response must be a JSON object"
        assert run_data.get("success") is True, (
            "The server test execution did not report success: "
            f"{run_data.get('message', run_data)!r}"
        )
    except requests.RequestException as exc:
        pytest.fail(f"Live QuantumShield API request failed: {exc}")
    finally:
        session.close()


if __name__ == "__main__":
    # Keep direct invocation useful without making pytest test functions return values.
    if os.environ.get(INTEGRATION_FLAG) != "1":
        raise SystemExit(
            f"Set {INTEGRATION_FLAG}=1 and {SESSION_COOKIE_ENV} before running live checks."
        )
    raise SystemExit(pytest.main([__file__, "-v"]))
