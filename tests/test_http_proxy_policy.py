import pytest

from web_demo.http_proxy_policy import (
    HTTPProxyRequestError,
    build_authenticated_loopback_request,
)

TOKEN = "a" * 64


def _request(method="POST", path="/oidc/authorize", body=b'{"client_id":"tcp_test_client"}', extra_headers=()):
    headers = ["Host: attacker.invalid"]
    if method == "POST":
        headers.extend(("Content-Type: application/json", f"Content-Length: {len(body)}"))
    headers.extend(extra_headers)
    raw = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(headers) + "\r\n\r\n"
    return raw.encode("ascii") + body


def test_authorize_request_is_rebuilt_for_loopback_and_internal_token():
    result = build_authenticated_loopback_request(_request(), TOKEN, 9000)
    assert b"POST /oidc/authorize HTTP/1.1" in result
    assert b"Host: 127.0.0.1:9000" in result
    assert b"Connection: close" in result
    assert b"X-KEMTLS-Session: true" in result
    assert (b"X-KEMTLS-Proxy-Token: " + TOKEN.encode()) in result
    assert b"attacker.invalid" not in result


def test_only_exact_oidc_paths_are_allowed():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(_request(path="/admin"), TOKEN, 9000)
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(_request(path="/oidc/token?x=1"), TOKEN, 9000)


def test_client_cannot_supply_internal_proxy_headers():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(
            _request(extra_headers=("X-KEMTLS-Proxy-Token: forged",)), TOKEN, 9000
        )


def test_transfer_encoding_and_duplicate_content_length_are_rejected():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(
            _request(extra_headers=("Transfer-Encoding: chunked",)), TOKEN, 9000
        )
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(
            _request(extra_headers=("Content-Length: 1",)), TOKEN, 9000
        )


def test_body_length_and_json_are_validated():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(
            _request(body=b'{"ok":true}', extra_headers=("Content-Length: 1",)), TOKEN, 9000
        )
    bad_json = _request(body=b"not-json")
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(bad_json, TOKEN, 9000)


def test_userinfo_requires_bearer_and_forwards_only_to_userinfo():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(
            b"GET /oidc/userinfo HTTP/1.1\r\nHost: x\r\n\r\n", TOKEN, 9000
        )
    raw = b"GET /oidc/userinfo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz123456\r\n\r\n"
    result = build_authenticated_loopback_request(raw, TOKEN, 9000)
    assert b"Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456" in result


def test_get_request_with_body_is_rejected():
    raw = b"GET /.well-known/openid-configuration HTTP/1.1\r\nHost: x\r\n\r\nX"
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(raw, TOKEN, 9000)


def test_untrusted_proxy_secret_or_invalid_port_is_rejected():
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(_request(), "short", 9000)
    with pytest.raises(HTTPProxyRequestError):
        build_authenticated_loopback_request(_request(), TOKEN, 70000)
