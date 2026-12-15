"""Strict HTTP request policy for the authenticated KEMTLS-to-Flask bridge.

The TCP bridge is a narrowly scoped OIDC transport, not a general-purpose
reverse proxy. Only the OIDC routes required by the prototype are forwarded.
"""
from __future__ import annotations

import json
import re
from typing import Final

MAX_REQUEST_BYTES: Final[int] = 131072
MAX_HEADER_BYTES: Final[int] = 16384
MAX_BODY_BYTES: Final[int] = 65536

_ALLOWED_ROUTES: Final[set[tuple[str, str]]] = {
    ("POST", "/oidc/authorize"),
    ("POST", "/oidc/token"),
    ("GET", "/oidc/userinfo"),
    ("GET", "/.well-known/openid-configuration"),
    ("GET", "/oidc/jwks"),
}
_ALLOWED_HEADERS: Final[set[str]] = {
    "host", "content-type", "content-length", "authorization", "accept", "user-agent"
}
_HEADER_NAME_RE: Final[re.Pattern[bytes]] = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_BEARER_RE: Final[re.Pattern[str]] = re.compile(r"^Bearer [A-Za-z0-9._~+/=-]{16,8192}$")
_JSON_CONTENT_TYPE_RE: Final[re.Pattern[str]] = re.compile(
    r"^application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?$", re.IGNORECASE
)


class HTTPProxyRequestError(ValueError):
    """Raised when a decrypted TCP payload is not an allowed OIDC HTTP request."""


def build_authenticated_loopback_request(
    raw_request: bytes,
    proxy_token: str,
    backend_port: int,
) -> bytes:
    """Validate a bounded HTTP/1.1 OIDC request and rebuild it for loopback.

    Client-supplied hop-by-hop and KEMTLS-internal headers are never forwarded.
    The only forwarded routes are the exact authorization/token/userinfo and
    public OIDC metadata routes. The trusted proxy headers are injected here.
    """
    if not isinstance(raw_request, bytes) or not raw_request:
        raise HTTPProxyRequestError("request must be non-empty bytes")
    if len(raw_request) > MAX_REQUEST_BYTES:
        raise HTTPProxyRequestError("request exceeds the maximum size")
    if not isinstance(proxy_token, str) or len(proxy_token) < 32:
        raise HTTPProxyRequestError("internal proxy token is missing or too short")
    try:
        token_bytes = proxy_token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise HTTPProxyRequestError("internal proxy token must be ASCII") from exc
    if not isinstance(backend_port, int) or isinstance(backend_port, bool) or not 1 <= backend_port <= 65535:
        raise HTTPProxyRequestError("invalid loopback backend port")

    separator = raw_request.find(b"\r\n\r\n")
    if separator < 0:
        raise HTTPProxyRequestError("HTTP header/body separator is missing")
    if separator > MAX_HEADER_BYTES:
        raise HTTPProxyRequestError("HTTP headers exceed the maximum size")

    header_block = raw_request[:separator]
    body = raw_request[separator + 4 :]
    lines = header_block.split(b"\r\n")
    if not lines or not lines[0]:
        raise HTTPProxyRequestError("HTTP request line is missing")

    try:
        request_line = lines[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise HTTPProxyRequestError("HTTP request line must be ASCII") from exc
    parts = request_line.split(" ")
    if len(parts) != 3 or parts[2] != "HTTP/1.1":
        raise HTTPProxyRequestError("only strict HTTP/1.1 origin-form requests are allowed")
    method, target, _version = parts
    if (method, target) not in _ALLOWED_ROUTES:
        raise HTTPProxyRequestError("HTTP method/path is not allowed through the TCP OIDC bridge")
    if any(ch in target for ch in ("?", "#", "\\", "%")):
        raise HTTPProxyRequestError("query, fragment, encoded, and backslash paths are not allowed")

    headers: dict[str, str] = {}
    for raw_line in lines[1:]:
        if not raw_line or raw_line[:1] in (b" ", b"\t"):
            raise HTTPProxyRequestError("empty or folded HTTP header line is not allowed")
        if b"\r" in raw_line or b"\n" in raw_line or b":" not in raw_line:
            raise HTTPProxyRequestError("malformed HTTP header")
        raw_name, raw_value = raw_line.split(b":", 1)
        if not _HEADER_NAME_RE.fullmatch(raw_name):
            raise HTTPProxyRequestError("invalid HTTP header name")
        try:
            name = raw_name.decode("ascii").lower()
            value = raw_value.strip(b" \t").decode("ascii")
        except UnicodeDecodeError as exc:
            raise HTTPProxyRequestError("HTTP headers must use ASCII values") from exc
        if any(ord(ch) < 32 and ch != "\t" for ch in value) or "\x7f" in value:
            raise HTTPProxyRequestError("control characters are not allowed in HTTP headers")
        if name in headers:
            raise HTTPProxyRequestError(f"duplicate HTTP header: {name}")
        if name in {"transfer-encoding", "upgrade", "connection", "keep-alive", "proxy-connection", "te", "trailer", "expect", "forwarded", "proxy-authorization"}:
            raise HTTPProxyRequestError(f"hop-by-hop/proxy header is not allowed: {name}")
        if name in {"x-kemtls-session", "x-kemtls-proxy-token"}:
            raise HTTPProxyRequestError("client cannot supply internal KEMTLS proxy headers")
        if name not in _ALLOWED_HEADERS:
            raise HTTPProxyRequestError(f"HTTP header is not allowed through the bridge: {name}")
        headers[name] = value

    if not headers.get("host"):
        raise HTTPProxyRequestError("HTTP/1.1 Host header is required")

    authorization = headers.get("authorization")
    if (method, target) == ("GET", "/oidc/userinfo"):
        if not authorization or not _BEARER_RE.fullmatch(authorization):
            raise HTTPProxyRequestError("OIDC UserInfo requires one valid Bearer authorization header")
    elif authorization is not None:
        raise HTTPProxyRequestError("Authorization header is only allowed for OIDC UserInfo")

    if method == "POST":
        content_type = headers.get("content-type", "")
        if not _JSON_CONTENT_TYPE_RE.fullmatch(content_type):
            raise HTTPProxyRequestError("POST requests must use application/json")
        content_length_text = headers.get("content-length")
        if content_length_text is None or not re.fullmatch(r"[0-9]{1,6}", content_length_text):
            raise HTTPProxyRequestError("POST request requires one valid Content-Length")
        content_length = int(content_length_text)
        if content_length > MAX_BODY_BYTES or content_length != len(body):
            raise HTTPProxyRequestError("POST body length is invalid or exceeds the limit")
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPProxyRequestError("POST body must be valid UTF-8 JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPProxyRequestError("POST JSON body must be an object")
    else:
        content_length_text = headers.get("content-length", "0")
        if content_length_text not in ("", "0") or body:
            raise HTTPProxyRequestError("GET requests must not contain a body")
        if "content-type" in headers:
            raise HTTPProxyRequestError("GET requests must not contain Content-Type")

    # Rebuild the request from a strict allowlist. Never forward the client's
    # Host, Connection, Cookie, X-Forwarded-*, or internal trust headers.
    forwarded = [
        f"{method} {target} HTTP/1.1",
        f"Host: 127.0.0.1:{backend_port}",
    ]
    for name in ("accept", "user-agent", "content-type", "content-length", "authorization"):
        if name in headers:
            canonical = "-".join(part.capitalize() for part in name.split("-"))
            forwarded.append(f"{canonical}: {headers[name]}")
    forwarded.extend((
        "Connection: close",
        "X-KEMTLS-Session: true",
        "X-KEMTLS-Proxy-Token: " + token_bytes.decode("ascii"),
    ))
    return ("\r\n".join(forwarded) + "\r\n\r\n").encode("ascii") + body
