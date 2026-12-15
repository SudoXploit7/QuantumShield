#!/usr/bin/env python3
"""Native TCP KEMTLS client with independent server KEM-key pinning.

The client MUST be provisioned with the expected server ML-KEM public key
through a trusted out-of-band channel before connecting. A key or fingerprint
received in SERVER_HELLO is never treated as a trust anchor.

This is a project prototype. Do not describe it as a production-ready TLS
replacement without an independent protocol and implementation review.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import struct
import sys
import urllib.request
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kemtls.handshake import KEM_ALG
from kemtls.channel import SecureChannel
from oqs import KeyEncapsulation
from web_demo.oidc_security import create_pkce_pair


TCP_KEMTLS_PORT = 9999
HTTP_OIDC_PORT = 9000
MAX_FRAME_SIZE = 1_048_576
TRUSTED_SERVER_KEY_ENV = "QUANTUMSHIELD_TCP_SERVER_KEM_PK_HEX"


class KEMTLSTCPClient:
    """TCP client that pins the server's long-term ML-KEM public key."""

    def __init__(
        self,
        server_host: str = "localhost",
        server_port: int = TCP_KEMTLS_PORT,
        web_host: str = "http://localhost:9000",
        mutual_auth: bool = True,
        trusted_server_kem_pk_hex: str | None = None,
    ):
        self.server_host = server_host
        self.server_port = int(server_port)
        self.web_host = web_host.rstrip("/")
        self.mutual_auth = bool(mutual_auth)
        self.sock: socket.socket | None = None
        self.channel: SecureChannel | None = None
        self.kem = KeyEncapsulation(KEM_ALG)
        self._pending_authorizations: dict[str, dict[str, str]] = {}

        # An explicit constructor value takes precedence. Otherwise read the
        # independently provisioned pin from the client process environment.
        # An empty explicit value intentionally remains invalid.
        self._configured_server_pin_hex = (
            trusted_server_kem_pk_hex
            if trusted_server_kem_pk_hex is not None
            else os.environ.get(TRUSTED_SERVER_KEY_ENV, "")
        )

    def _load_trusted_server_key(self) -> bytes:
        """Load and validate the independently provisioned server KEM pin."""
        pin_hex = self._configured_server_pin_hex
        if not isinstance(pin_hex, str) or not pin_hex.strip():
            raise RuntimeError(
                f"Server identity pin is missing. Configure {TRUSTED_SERVER_KEY_ENV}."
            )

        try:
            trusted_key = bytes.fromhex(pin_hex.strip())
        except ValueError as exc:
            raise RuntimeError(
                f"{TRUSTED_SERVER_KEY_ENV} must contain valid hexadecimal"
            ) from exc

        if not trusted_key:
            raise RuntimeError("Server identity pin is empty")

        expected_length = self.kem.details.get("length_public_key")
        if not isinstance(expected_length, int) or len(trusted_key) != expected_length:
            raise RuntimeError(
                "Server identity pin has an invalid ML-KEM public-key length"
            )

        return trusted_key

    def _verify_server_hello(
        self,
        server_hello: dict[str, Any],
        trusted_server_kem_pk: bytes,
    ) -> tuple[bytes, str, str]:
        """Validate SERVER_HELLO against the out-of-band server public-key pin.

        Returns (server_public_key, server_nonce_hex, fingerprint_hex).
        Raises RuntimeError on malformed or untrusted server identity data.
        """
        if not isinstance(server_hello, dict):
            raise RuntimeError("Invalid SERVER_HELLO: expected a JSON object")
        if server_hello.get("type") != "SERVER_HELLO":
            raise RuntimeError("Invalid server response: expected SERVER_HELLO")
        if server_hello.get("kem_algorithm") != KEM_ALG:
            raise RuntimeError("Server KEM algorithm does not match the configured algorithm")
        if not isinstance(trusted_server_kem_pk, bytes) or not trusted_server_kem_pk:
            raise RuntimeError("Independently trusted server KEM pin is missing")

        server_pk_hex = server_hello.get("kem_pk")
        if not isinstance(server_pk_hex, str) or not server_pk_hex:
            raise RuntimeError("SERVER_HELLO is missing kem_pk")
        try:
            server_kem_pk = bytes.fromhex(server_pk_hex)
        except ValueError as exc:
            raise RuntimeError("SERVER_HELLO contains malformed kem_pk hex") from exc

        expected_length = self.kem.details.get("length_public_key")
        if not isinstance(expected_length, int) or len(server_kem_pk) != expected_length:
            raise RuntimeError("SERVER_HELLO contains an invalid ML-KEM public-key length")

        if not hmac.compare_digest(server_kem_pk, trusted_server_kem_pk):
            raise RuntimeError(
                "Server public key does not match the independently trusted pin"
            )

        # The fingerprint is a consistency/display field. The actual trust
        # decision above is based on the separately provisioned full public key.
        supplied_fingerprint = server_hello.get("key_fingerprint_sha256")
        calculated_fingerprint = hashlib.sha256(server_kem_pk).hexdigest()
        if not isinstance(supplied_fingerprint, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", supplied_fingerprint
        ):
            raise RuntimeError("SERVER_HELLO has a missing or malformed key fingerprint")
        if not hmac.compare_digest(
            supplied_fingerprint.lower(), calculated_fingerprint
        ):
            raise RuntimeError("SERVER_HELLO key fingerprint does not match kem_pk")

        server_nonce_hex = server_hello.get("server_nonce")
        if not isinstance(server_nonce_hex, str) or not server_nonce_hex:
            raise RuntimeError("SERVER_HELLO is missing server_nonce")
        try:
            server_nonce = bytes.fromhex(server_nonce_hex)
        except ValueError as exc:
            raise RuntimeError("SERVER_HELLO contains malformed server_nonce") from exc
        if len(server_nonce) != 32:
            raise RuntimeError("SERVER_HELLO server_nonce must be exactly 32 bytes")

        return server_kem_pk, server_nonce_hex.lower(), calculated_fingerprint

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int, *, allow_initial_eof: bool = False) -> bytes | None:
        chunks = bytearray()
        while len(chunks) < size:
            chunk = sock.recv(size - len(chunks))
            if not chunk:
                if allow_initial_eof and not chunks:
                    return None
                raise ConnectionError("Connection closed while receiving a framed message")
            chunks.extend(chunk)
        return bytes(chunks)

    def _send_message(self, message: dict[str, Any]) -> None:
        if self.sock is None:
            raise ConnectionError("TCP socket is not connected")
        data = json.dumps(message, separators=(",", ":")).encode("utf-8")
        if not data or len(data) > MAX_FRAME_SIZE:
            raise ValueError("TCP KEMTLS message is empty or exceeds the 1 MiB limit")
        self.sock.sendall(struct.pack("!I", len(data)) + data)

    def _recv_message(self) -> dict[str, Any] | None:
        if self.sock is None:
            raise ConnectionError("TCP socket is not connected")
        header = self._recv_exact(self.sock, 4, allow_initial_eof=True)
        if header is None:
            return None
        length = struct.unpack("!I", header)[0]
        if length <= 0 or length > MAX_FRAME_SIZE:
            raise ValueError("Invalid TCP KEMTLS frame length")
        payload = self._recv_exact(self.sock, length)
        assert payload is not None
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON in TCP KEMTLS frame") from exc
        if not isinstance(message, dict):
            raise ValueError("TCP KEMTLS frame must contain a JSON object")
        return message

    def _close_socket(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None
        self.channel = None

    def connect(self) -> None:
        """Connect and complete the pinned-key TCP KEM handshake."""
        # Fail before opening a network connection if no independent pin exists.
        trusted_server_pk = self._load_trusted_server_key()

        print(
            f"\n[KEMTLS CLIENT] Connecting to "
            f"{self.server_host}:{self.server_port}..."
        )
        try:
            self.sock = socket.create_connection(
                (self.server_host, self.server_port), timeout=15
            )
            self.sock.settimeout(30)

            # STEP 1: Receive SERVER_HELLO and validate its identity before
            # encapsulating to the public key supplied by the peer.
            server_hello = self._recv_message()
            server_kem_pk, server_nonce, _fingerprint = self._verify_server_hello(
                server_hello, trusted_server_pk
            )
            print(
                f"[1/4] SERVER_HELLO identity verified — "
                f"pinned {len(server_kem_pk)}-byte public key"
            )

            # STEP 2: KEM encapsulation only after successful pin validation.
            ciphertext, shared_secret = self.kem.encap_secret(server_kem_pk)
            client_nonce = os.urandom(32).hex()
            self._send_message({
                "type": "CLIENT_KEM",
                "ciphertext": ciphertext.hex(),
                "client_nonce": client_nonce,
            })
            print("[2/4] Performed KEM encapsulation and sent CLIENT_KEM")

            # Transcript format must exactly match kemtls_server_tcp.py:
            # server KEM public key || ciphertext || (server_nonce || client_nonce).
            nonce_binding = (server_nonce + client_nonce).encode("ascii")
            transcript = server_kem_pk + ciphertext + nonce_binding
            transcript_hash = hashlib.sha3_256(transcript).digest()

            # STEP 3: Optional client authentication (KEMTLS-PDK extension).
            if self.mutual_auth:
                client_auth_kem = KeyEncapsulation(KEM_ALG)
                try:
                    client_auth_pk = client_auth_kem.generate_keypair()
                    self._send_message({
                        "type": "CLIENT_AUTH_KEY",
                        "client_kem_pk": client_auth_pk.hex(),
                    })
                    server_encap_message = self._recv_message()
                    if (
                        not server_encap_message
                        or server_encap_message.get("type") != "SERVER_AUTH_ENCAP"
                    ):
                        raise RuntimeError(
                            "Expected SERVER_AUTH_ENCAP for mutual authentication"
                        )
                    client_ciphertext_hex = server_encap_message.get("client_ciphertext")
                    if not isinstance(client_ciphertext_hex, str) or not client_ciphertext_hex:
                        raise RuntimeError("SERVER_AUTH_ENCAP is missing client_ciphertext")
                    try:
                        client_ciphertext = bytes.fromhex(client_ciphertext_hex)
                    except ValueError as exc:
                        raise RuntimeError(
                            "SERVER_AUTH_ENCAP contains malformed ciphertext"
                        ) from exc
                    expected_ct_length = client_auth_kem.details.get("length_ciphertext")
                    if (
                        not isinstance(expected_ct_length, int)
                        or len(client_ciphertext) != expected_ct_length
                    ):
                        raise RuntimeError(
                            "SERVER_AUTH_ENCAP ciphertext has an invalid length"
                        )
                    client_shared_secret = client_auth_kem.decap_secret(client_ciphertext)
                finally:
                    client_auth_kem.free()

                blended_secret = shared_secret + client_shared_secret
                channel_info = b"kemtls-pdk v1 mutual channel key"
            else:
                self._send_message({"type": "CLIENT_AUTH_SKIP"})
                blended_secret = shared_secret
                channel_info = b"kemtls v1 channel key"

            self.channel = SecureChannel(
                shared_secret=blended_secret,
                salt=ciphertext[:32],
                info=channel_info,
            )

            # STEP 4: Verify the server Finished MAC. This proves possession
            # of the private key corresponding to the already-pinned KEM key.
            finished_message = self._recv_message()
            if not finished_message or finished_message.get("type") != "FINISHED":
                raise RuntimeError("Expected server FINISHED message")
            received_server_mac = finished_message.get("mac")
            expected_server_mac = hmac.new(
                self.channel.key,
                b"server finished" + transcript_hash,
                digestmod=hashlib.sha3_256,
            ).hexdigest()
            if not isinstance(received_server_mac, str) or not hmac.compare_digest(
                received_server_mac, expected_server_mac
            ):
                raise RuntimeError("Server FINISHED MAC mismatch; identity not proven")

            # Client Finished proves possession of the client-side secret for
            # the selected authentication mode.
            client_mac = hmac.new(
                self.channel.key,
                b"client finished" + transcript_hash,
                digestmod=hashlib.sha3_256,
            ).hexdigest()
            self._send_message({"type": "CLIENT_FINISHED", "mac": client_mac})
            print("[4/4] Server identity pin and Finished MAC verified")

        except Exception:
            self._close_socket()
            raise

    def send_encrypted(self, payload: dict) -> dict:
        """Send an encrypted JSON message using the established channel."""
        if self.sock is None or self.channel is None:
            raise RuntimeError("KEMTLS channel is not established; call connect() first")
        encrypted = self.channel.encrypt(json.dumps(payload).encode("utf-8"))
        self._send_message({"type": "ENCRYPTED_DATA", "data": encrypted.hex()})
        message = self._recv_message()
        if not message:
            raise ConnectionError("Server closed before returning encrypted data")
        if message.get("type") == "ERROR":
            raise RuntimeError(message.get("message", message.get("error", "Server error")))
        if message.get("type") != "ENCRYPTED_DATA":
            raise RuntimeError(f"Unexpected response type: {message.get('type')!r}")
        try:
            response_bytes = bytes.fromhex(message["data"])
            plaintext = self.channel.decrypt(response_bytes)
            response = json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise RuntimeError("Unable to decrypt or decode server response") from exc
        if not isinstance(response, dict):
            raise RuntimeError("Decrypted server response is not a JSON object")
        return response

    def _recv_http_response(self) -> bytes:
        """Receive encrypted HTTP response chunks until the CLOSE frame."""
        if self.sock is None or self.channel is None:
            raise RuntimeError("KEMTLS channel is not established")
        raw_bytes = bytearray()
        while True:
            message = self._recv_message()
            if message is None or message.get("type") == "CLOSE":
                break
            if message.get("type") == "ERROR":
                raise RuntimeError(message.get("message", message.get("error", "Server error")))
            if message.get("type") != "ENCRYPTED_DATA":
                raise RuntimeError(
                    f"Unexpected response frame: {message.get('type')!r}"
                )
            try:
                raw_bytes.extend(
                    self.channel.decrypt(bytes.fromhex(message["data"]))
                )
            except Exception as exc:
                raise RuntimeError("Unable to decrypt HTTP response chunk") from exc
        return bytes(raw_bytes)

    @staticmethod
    def _parse_http_json(raw_bytes: bytes) -> dict:
        response_text = raw_bytes.decode("utf-8", errors="replace")
        separator = "\r\n\r\n"
        if separator not in response_text:
            raise RuntimeError("Malformed HTTP response: missing header/body separator")
        _headers, body = response_text.split(separator, 1)
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError("HTTP response body is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise RuntimeError("HTTP response JSON must be an object")
        return parsed

    def _send_http_json(self, path: str, payload: dict) -> dict:
        if self.sock is None or self.channel is None:
            raise RuntimeError("KEMTLS channel is not established; call connect() first")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {self.server_host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        encrypted_request = self.channel.encrypt(request)
        self._send_message({"type": "ENCRYPTED_DATA", "data": encrypted_request.hex()})
        return self._parse_http_json(self._recv_http_response())

    def authorize(
        self,
        username: str,
        password: str = "",
        client_id: str = "tcp_test_client",
        state: str | None = None,
        redirect_uri: str = "",
    ) -> dict:
        """Send an authorization request with a fresh PKCE S256 verifier."""
        verifier, challenge = create_pkce_pair()
        payload = {
            "username": username,
            "password": password,
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if state is not None:
            payload["state"] = state
        try:
            response = self._send_http_json("/oidc/authorize", payload)
            if response.get("success"):
                auth_code = response.get("authorization", {}).get("code", "")
                if not isinstance(auth_code, str) or not auth_code:
                    return {"status": "error", "message": "Authorization response omitted code"}
                self._pending_authorizations[auth_code] = {
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                }
                return {"status": "success", "auth_code": auth_code}
            return {
                "status": "error",
                "message": response.get("message", response.get("error_description", response.get("error", "Authorization failed"))),
            }
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def get_token(
        self,
        auth_code: str,
        username: str = "",
        client_id: str | None = None,
    ) -> dict:
        """Exchange only an auth code created by this client instance, with PKCE."""
        pending = self._pending_authorizations.get(auth_code)
        if pending is None:
            return {"status": "error", "message": "No matching pending authorization/PKCE verifier"}
        expected_client_id = pending["client_id"]
        if client_id is not None and client_id != expected_client_id:
            return {"status": "error", "message": "client_id does not match the authorization request"}

        payload = {
            "code": auth_code,
            "grant_type": "authorization_code",
            "client_id": expected_client_id,
            "redirect_uri": pending["redirect_uri"],
            "code_verifier": pending["code_verifier"],
        }
        try:
            response = self._send_http_json("/oidc/token", payload)
            if response.get("id_token"):
                self._pending_authorizations.pop(auth_code, None)
                return {
                    "status": "success",
                    "id_token": response["id_token"],
                    "access_token": response.get("access_token", ""),
                    "sig_pk_hex": response.get("sig_pk_hex", ""),
                }
            return {
                "status": "error",
                "message": response.get("error_description", response.get("error", "Token exchange failed")),
            }
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def redeem_token_for_dashboard(
        self, id_token: str, sig_pk_hex: str, username: str
    ) -> str | None:
        """Redeem a signed token with the web application for a dashboard URL."""
        url = f"{self.web_host}/kemtls/redeem-tcp-token"
        body = json.dumps(
            {
                "id_token": id_token,
                "sig_pk_hex": sig_pk_hex,
                "username": username,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))
        return data.get("dashboard_url")

    def close(self) -> None:
        """Close the TCP connection and release the local KEM context."""
        if self.sock is not None:
            try:
                try:
                    self._send_message({"type": "CLOSE"})
                except Exception:
                    pass
            finally:
                self._close_socket()
        self.channel = None
        if getattr(self, "kem", None) is not None:
            try:
                self.kem.free()
            finally:
                self.kem = None


if __name__ == "__main__":
    client = KEMTLSTCPClient()
    try:
        client.connect()
        print("TCP KEMTLS handshake completed successfully.")
    except Exception as exc:
        print(f"TCP KEMTLS connection failed: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        client.close()
