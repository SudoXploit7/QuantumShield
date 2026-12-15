"""Small, dependency-free validation helpers for QuantumShield's OIDC code flow.

These helpers implement exact client/redirect binding and PKCE S256 checks.
They are not a complete OpenID Connect certification or a replacement for a
reviewed authorization server.
"""
from __future__ import annotations

import base64
import hashlib
import math
import re
import secrets
import time
from typing import Any, Mapping

_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


def create_pkce_pair() -> tuple[str, str]:
    """Return an RFC 7636 verifier and S256 challenge for a public client."""
    verifier = secrets.token_urlsafe(48)  # 64 URL-safe characters
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def reserve_nonce_once(
    nonce_store: dict[str, float],
    nonce: str,
    *,
    now: float | None = None,
    lifetime_seconds: int = 600,
) -> bool:
    """Reserve a nonce once. The caller MUST hold its store lock.

    Returns False when the nonce is already reserved and still live. Expired
    entries are replaced. Keeping lookup and reservation in the same caller
    lock prevents two concurrent authorization requests from reusing a nonce.
    """
    current_time = time.time() if now is None else now
    if not isinstance(nonce, str) or not nonce or len(nonce) > 256:
        return False
    if (
        isinstance(current_time, bool)
        or not isinstance(current_time, (int, float))
        or not math.isfinite(float(current_time))
        or isinstance(lifetime_seconds, bool)
        or not isinstance(lifetime_seconds, int)
        or lifetime_seconds < 1
    ):
        return False
    expires_at = nonce_store.get(nonce)
    if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
        if float(expires_at) > float(current_time):
            return False
    nonce_store[nonce] = float(current_time) + lifetime_seconds
    return True


def validate_authorization_request(
    client_registry: Mapping[str, Any],
    client_id: Any,
    redirect_uri: Any,
    code_challenge: Any,
    code_challenge_method: Any,
) -> str | None:
    """Validate a registered public client, exact redirect URI and PKCE S256.

    Returns None for a valid request, otherwise a safe error description.
    A client with no registered redirect URIs is a programmatic client and must
    send an empty redirect_uri. A client with registered URIs must send one
    exact allowlisted URI.
    """
    if not isinstance(client_id, str) or not client_id.strip():
        return "client_id is required"
    config = client_registry.get(client_id)
    if not isinstance(config, Mapping):
        return "client_id is not registered"

    if not isinstance(redirect_uri, str):
        return "redirect_uri must be a string"
    allowed = config.get("redirect_uris", set())
    if not isinstance(allowed, (set, frozenset, list, tuple)):
        return "client redirect URI registration is invalid"
    allowed_uris = set(allowed)
    if allowed_uris:
        if not redirect_uri or redirect_uri not in allowed_uris:
            return "redirect_uri is not registered for this client"
    elif redirect_uri:
        return "this programmatic client does not accept redirect_uri"

    if code_challenge_method != "S256":
        return "only PKCE code_challenge_method=S256 is supported"
    if not isinstance(code_challenge, str) or not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
        return "a valid PKCE S256 code_challenge is required"

    return None


def validate_code_redemption(
    auth_entry: Mapping[str, Any],
    token_request: Mapping[str, Any],
    *,
    now: float | None = None,
    lifetime_seconds: int = 300,
) -> str | None:
    """Validate auth-code age, client binding, redirect binding and PKCE.

    The caller must hold the authorization-code-store lock while looking up
    the entry and must remove the code only after this function succeeds.
    """
    created_at = auth_entry.get("created_at")
    if (
        isinstance(created_at, bool)
        or not isinstance(created_at, (int, float))
        or not math.isfinite(float(created_at))
    ):
        return "authorization code metadata is invalid"

    current_time = time.time() if now is None else now
    age = current_time - float(created_at)
    if age < 0 or age > lifetime_seconds:
        return "authorization code expired"

    expected_client_id = auth_entry.get("client_id")
    supplied_client_id = token_request.get("client_id")
    if (
        not isinstance(expected_client_id, str)
        or not expected_client_id
        or not isinstance(supplied_client_id, str)
        or supplied_client_id != expected_client_id
    ):
        return "client_id does not match the authorization request"

    expected_redirect_uri = auth_entry.get("redirect_uri", "")
    supplied_redirect_uri = token_request.get("redirect_uri", "")
    if not isinstance(expected_redirect_uri, str) or not isinstance(supplied_redirect_uri, str):
        return "redirect_uri is invalid"
    if supplied_redirect_uri != expected_redirect_uri:
        return "redirect_uri does not match the authorization request"

    if auth_entry.get("code_challenge_method") != "S256":
        return "authorization code has an unsupported PKCE method"
    expected_challenge = auth_entry.get("code_challenge")
    verifier = token_request.get("code_verifier")
    if not isinstance(expected_challenge, str) or not _PKCE_CHALLENGE_RE.fullmatch(expected_challenge):
        return "authorization code has invalid PKCE metadata"
    if not isinstance(verifier, str) or not _PKCE_VERIFIER_RE.fullmatch(verifier):
        return "a valid PKCE code_verifier is required"

    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    actual_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    if not secrets.compare_digest(actual_challenge, expected_challenge):
        return "PKCE code_verifier does not match"

    return None
