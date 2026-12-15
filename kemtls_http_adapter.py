"""
KEMTLS HTTP Adapter — Route HTTP requests through the KEMTLS secure channel.

Provides:
- KEMTLSSession: HTTP-based OIDC client using an ML-KEM-derived AES-GCM key.
- KEMTLSTCPSession: OIDC client using the native KEMTLS TCP transport.

SECURITY REQUIREMENT:
The HTTP client requires QUANTUMSHIELD_SERVER_SIG_PK_HEX to be set to the
server's independently provisioned ML-DSA public key (hex). Obtain this key
through a trusted out-of-band channel, not from the HTTP handshake response.
The server must sign with the matching private key. This adapter does not
configure or persist the server's private key. Do not treat the system as
production-ready until server key persistence and end-to-end tests are done.
"""

import hashlib
import hmac
import json
import os

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from kemtls.handshake import KEM_ALG
from web_demo.pq_crypto_real import SIG_ALG
from web_demo.oidc_security import create_pkce_pair


class KEMTLSChannel:
    """Local AES-256-GCM channel for encrypting and decrypting payloads."""

    def __init__(self, shared_secret: bytes, salt: bytes):
        if not isinstance(shared_secret, bytes) or not shared_secret:
            raise ValueError("A non-empty KEM shared secret is required")
        if not isinstance(salt, bytes) or not salt:
            raise ValueError("A non-empty HKDF salt is required")

        hkdf = HKDF(
            algorithm=SHA256(),
            length=32,
            salt=salt,
            info=b"kemtls v1 channel key",
        )
        self.key = hkdf.derive(shared_secret)
        self.aes = AESGCM(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.aes.encrypt(nonce, plaintext, None)

    def decrypt(self, data: bytes) -> bytes:
        if not isinstance(data, bytes) or len(data) < 28:
            raise ValueError("Encrypted payload is too short")
        nonce = data[:12]
        ciphertext = data[12:]
        return self.aes.decrypt(nonce, ciphertext, None)


class KEMTLSSession:
    """HTTP session that sends OIDC requests over an AES-GCM channel."""

    def __init__(self, base_url: str = "http://localhost:9000"):
        self.base_url = base_url.rstrip("/")
        self.session_id = None
        self.channel = None
        self._http = requests.Session()
        self._pending_authorizations: dict[str, dict[str, str]] = {}

    def establish(self) -> dict:
        """Perform the HTTP handshake and establish the local encrypted channel."""
        import oqs

        # Generate a fresh client ML-KEM key pair.
        client_kem = oqs.KeyEncapsulation(KEM_ALG)
        client_pk = client_kem.generate_keypair()

        # Send the client public key to the server.
        response = self._http.post(
            f"{self.base_url}/kemtls/handshake",
            json={"client_kem_pk": client_pk.hex()},
            timeout=30,
        )
        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError("Handshake rejected: server returned invalid JSON") from exc

        if not isinstance(data, dict) or data.get("success") is not True:
            raise RuntimeError(f"KEMTLS handshake failed: {data}")

        # Decode the KEM ciphertext.
        ciphertext_hex = data.get("kem_ciphertext")
        if not isinstance(ciphertext_hex, str) or not ciphertext_hex.strip():
            raise RuntimeError("Handshake rejected: missing KEM ciphertext")

        try:
            ciphertext = bytes.fromhex(ciphertext_hex)
        except ValueError as exc:
            raise RuntimeError("Handshake rejected: malformed KEM ciphertext") from exc

        if len(ciphertext) < 32:
            raise RuntimeError("Handshake rejected: KEM ciphertext is too short")

        # Require both server-authentication fields. Never skip verification
        # when either field is absent or empty.
        sig_pk_hex = data.get("sig_pk_hex")
        signature_hex = data.get("signature_hex")

        if not isinstance(sig_pk_hex, str) or not sig_pk_hex.strip():
            raise RuntimeError("Handshake rejected: missing server public key")

        if not isinstance(signature_hex, str) or not signature_hex.strip():
            raise RuntimeError("Handshake rejected: missing server signature")

        try:
            received_sig_pk = bytes.fromhex(sig_pk_hex)
            signature = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise RuntimeError("Handshake rejected: malformed authentication data") from exc

        if not received_sig_pk or not signature:
            raise RuntimeError("Handshake rejected: empty authentication data")

        # Load the expected server verification key from independently
        # provisioned client configuration. Never learn the trust anchor from
        # the same HTTP response that carries the signature.
        trusted_sig_pk_hex = os.environ.get("QUANTUMSHIELD_SERVER_SIG_PK_HEX", "").strip()
        if not trusted_sig_pk_hex:
            raise RuntimeError(
                "Handshake rejected: QUANTUMSHIELD_SERVER_SIG_PK_HEX is not configured"
            )

        try:
            trusted_sig_pk = bytes.fromhex(trusted_sig_pk_hex)
        except ValueError as exc:
            raise RuntimeError(
                "Handshake rejected: trusted server public key is not valid hexadecimal"
            ) from exc

        if not trusted_sig_pk:
            raise RuntimeError("Handshake rejected: trusted server public key is empty")

        # The key received from the peer must exactly match the independently
        # provisioned trust anchor. compare_digest avoids content-dependent
        # early-exit comparisons.
        if not hmac.compare_digest(received_sig_pk, trusted_sig_pk):
            raise RuntimeError(
                "Handshake rejected: server signing key does not match the trusted key"
            )

        # This transcript must match the server's transcript construction:
        # client public key || server signing public key || KEM ciphertext.
        transcript_hash = hashlib.sha3_256(
            client_pk + trusted_sig_pk + ciphertext
        ).digest()

        verifier = oqs.Signature(SIG_ALG)
        try:
            signature_valid = verifier.verify(
                transcript_hash,
                signature,
                trusted_sig_pk,
            )
        except Exception as exc:
            raise RuntimeError("Server signature verification failed") from exc

        if not signature_valid:
            raise RuntimeError("Handshake rejected: invalid server signature")

        # Decapsulate only after the required signature check succeeds.
        try:
            shared_secret = client_kem.decap_secret(ciphertext)
        except Exception as exc:
            raise RuntimeError("Handshake rejected: KEM decapsulation failed") from exc

        session_id = data.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            raise RuntimeError("Handshake rejected: missing session ID")

        # Match the server's current HKDF parameters: salt=ciphertext[:32].
        self.session_id = session_id
        self.channel = KEMTLSChannel(shared_secret, salt=ciphertext[:32])

        return data

    def send_oidc_request(self, oidc_request: dict) -> dict:
        """Encrypt and send one OIDC request, then decrypt the response."""
        if self.channel is None or self.session_id is None:
            raise RuntimeError("KEMTLS session not established. Call establish() first.")

        plaintext = json.dumps(oidc_request).encode("utf-8")
        encrypted = self.channel.encrypt(plaintext)

        response = self._http.post(
            f"{self.base_url}/kemtls/send",
            json={
                "session_id": self.session_id,
                "encrypted_data": encrypted.hex(),
            },
            timeout=30,
        )
        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError("OIDC request failed: server returned invalid JSON") from exc

        if not isinstance(data, dict):
            raise RuntimeError("OIDC request failed: unexpected server response")

        if "error" in data:
            return data

        encrypted_response_hex = data.get("encrypted_data")
        if not isinstance(encrypted_response_hex, str) or not encrypted_response_hex:
            raise RuntimeError("OIDC response is missing encrypted_data")

        try:
            encrypted_response = bytes.fromhex(encrypted_response_hex)
            decrypted = self.channel.decrypt(encrypted_response)
            return json.loads(decrypted.decode("utf-8"))
        except Exception as exc:
            raise RuntimeError("Failed to decrypt or decode OIDC response") from exc

    def authorize(self, username: str, password: str, **kwargs) -> dict:
        """Send authorization with a fresh PKCE S256 verifier."""
        client_id = kwargs.get("client_id", "quantumshield-client")
        redirect_uri = kwargs.get("redirect_uri", "")
        verifier, challenge = create_pkce_pair()
        request_data = {
            "type": "authorize",
            "username": username,
            "password": password,
            "response_type": kwargs.get("response_type", "code"),
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": kwargs.get("state", os.urandom(16).hex()),
            "nonce": kwargs.get("nonce", os.urandom(16).hex()),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        response = self.send_oidc_request(request_data)
        auth_code = response.get("authorization", {}).get("code") if isinstance(response, dict) else None
        if isinstance(auth_code, str) and auth_code:
            self._pending_authorizations[auth_code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }
        return response

    def exchange_token(self, auth_code: str, **kwargs) -> dict:
        """Exchange an auth code using its paired PKCE verifier and client binding."""
        pending = self._pending_authorizations.get(auth_code)
        if pending is None:
            return {"error": "invalid_request", "message": "No matching pending authorization/PKCE verifier"}
        requested_client_id = kwargs.get("client_id", pending["client_id"])
        if requested_client_id != pending["client_id"]:
            return {"error": "invalid_request", "message": "client_id does not match the authorization request"}
        request_data = {
            "type": "token",
            "code": auth_code,
            "grant_type": "authorization_code",
            "client_id": pending["client_id"],
            "redirect_uri": pending["redirect_uri"],
            "code_verifier": pending["code_verifier"],
        }
        response = self.send_oidc_request(request_data)
        if isinstance(response, dict) and response.get("success"):
            self._pending_authorizations.pop(auth_code, None)
        return response

    def get_userinfo(self, access_token: str) -> dict:
        """Fetch OIDC user information through the encrypted channel."""
        return self.send_oidc_request({
            "type": "userinfo",
            "access_token": access_token,
        })

    def close(self):
        """Clear the local session and close the underlying HTTP session."""
        self.session_id = None
        self.channel = None
        self._http.close()


class KEMTLSTCPSession:
    """OIDC client using the native socket-level KEMTLS TCP transport."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = int(os.environ.get("KEMTLS_TCP_PORT", 9999)),
    ):
        self.host = host
        self.port = port
        self._client = None

    def _ensure_connected(self):
        """Connect and perform the TCP handshake if not already connected."""
        if self._client is None:
            from kemtls_client_tcp import KEMTLSTCPClient

            self._client = KEMTLSTCPClient(
                server_host=self.host,
                server_port=self.port,
            )
            self._client.connect()

    def _send(self, payload: dict) -> dict:
        """Send one OIDC payload over the established TCP secure channel."""
        self._ensure_connected()
        return self._client.send_encrypted(payload)

    def authorize(self, username: str, password: str, **kwargs) -> dict:
        """Authorize via the native client, which manages a paired PKCE verifier."""
        self._ensure_connected()
        result = self._client.authorize(
            username=username,
            password=password,
            client_id=kwargs.get("client_id", "quantumshield-client"),
            state=kwargs.get("state"),
            redirect_uri=kwargs.get("redirect_uri", ""),
        )
        if result.get("status") == "success":
            return {"success": True, "authorization": {"code": result["auth_code"]}}
        return {"success": False, "error": result.get("message", "Authorization failed")}

    def exchange_token(self, auth_code: str, **kwargs) -> dict:
        """Exchange via the native client, preserving client/redirect/PKCE binding."""
        self._ensure_connected()
        result = self._client.get_token(
            auth_code,
            client_id=kwargs.get("client_id"),
        )
        if result.get("status") == "success":
            return {
                "success": True,
                "id_token": result.get("id_token"),
                "access_token": result.get("access_token"),
            }
        return {"success": False, "error": result.get("message", "Token exchange failed")}

    def get_userinfo(self, access_token: str) -> dict:
        """Fetch OIDC user information over TCP KEMTLS."""
        return self._send({
            "type": "userinfo",
            "access_token": access_token,
        })

    def discovery(self) -> dict:
        """Fetch OIDC discovery metadata over TCP KEMTLS."""
        return self._send({"type": "discovery"})

    def jwks(self) -> dict:
        """Fetch the JWKS over TCP KEMTLS."""
        return self._send({"type": "jwks"})

    def close(self):
        """Close the TCP connection, if one is open."""
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None


if __name__ == "__main__":
    print("KEMTLS HTTP Adapter")
    print("HTTP path (application-layer):")
    print("  session = KEMTLSSession('http://localhost:9000')")
    print("  session.establish()")
    print("  result = session.authorize(os.environ[\'QUANTUMSHIELD_DEMO_USERNAME\'], os.environ[\'QUANTUMSHIELD_DEMO_PASSWORD\'])")
    print()
    print("TCP path (socket-level):")
    print("  session = KEMTLSTCPSession(host='127.0.0.1', port=9001)")
    print("  result = session.authorize(os.environ[\'QUANTUMSHIELD_DEMO_USERNAME\'], os.environ[\'QUANTUMSHIELD_DEMO_PASSWORD\'])")
