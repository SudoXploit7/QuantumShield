"""
Post-quantum cryptographic primitive demonstrations and an experimental OIDC token service.

This module uses liboqs ML-KEM-768 and ML-DSA-65 primitives. RealKEMTLS is a
local component demonstration only: it does not implement a peer-to-peer
Finished exchange or authenticate a remote peer. PQTokenService is a separate
ML-DSA-signed token component. This module is not a standards-compliant
KEMTLS/TLS implementation or a production identity provider.
"""

import hashlib
import hmac
import json
import base64
import os
import stat
import tempfile
import time
from pathlib import Path
from datetime import datetime

import oqs

# ── Algorithm name detection ──────────────────────────────────────────
_enabled_kems = oqs.get_enabled_kem_mechanisms()
_enabled_sigs = oqs.get_enabled_sig_mechanisms()

if "ML-KEM-768" in _enabled_kems:
    KEM_ALG = "ML-KEM-768"
elif "Kyber768" in _enabled_kems:
    KEM_ALG = "Kyber768"
else:
    raise RuntimeError(f"No suitable KEM found. Available: {_enabled_kems}")

if "ML-DSA-65" in _enabled_sigs:
    SIG_ALG = "ML-DSA-65"
elif "Dilithium3" in _enabled_sigs:
    SIG_ALG = "Dilithium3"
else:
    raise RuntimeError(f"No suitable SIG found. Available: {_enabled_sigs}")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    padding = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * padding)


# ═══════════════════════════════════════════════════════════════════════
#  Local ML-KEM component demonstration (using liboqs)
# ═══════════════════════════════════════════════════════════════════════

class RealKEMTLS:
    """
    Local ML-KEM key-exchange demonstration using real post-quantum primitives.

    SECURITY LIMITATION:
    perform_handshake() runs both KEM roles in one process. It demonstrates
    encapsulation/decapsulation and shared-secret agreement only. It does not
    implement a peer-to-peer Finished-MAC exchange and does not authenticate a
    remote server. Do not describe this method as a complete KEMTLS handshake.
    """

    def __init__(self):
        # Local demonstration key only; this public key is not an authenticated server identity.
        self._kem = oqs.KeyEncapsulation(KEM_ALG)
        self.kem_pk = self._kem.generate_keypair()  # Long-term KEM pk

    def perform_handshake(self) -> dict:
        """
        Demonstrate local ML-KEM encapsulation and decapsulation.

        This method does not exchange a Finished message with a remote peer.
        Its success value means only that the two locally computed shared
        secrets match; it is not evidence of peer authentication.
        """
        steps = []
        total_start = time.perf_counter()

        client_random = os.urandom(32)
        server_random = os.urandom(32)

        # ── Step 1: Local KEM key generation ──────────────────────
        t0 = time.perf_counter()
        kem_pk_hex = self.kem_pk.hex()
        step1_time = (time.perf_counter() - t0) * 1000
        steps.append({
            "step": 1,
            "name": "LocalKEMKeyGeneration",
            "description": (
                f"Local demonstration generates an ML-KEM public key ({KEM_ALG}); "
                "the key is not independently pinned and does not authenticate a server."
            ),
            "direction": "local demonstration",
            "duration_ms": round(step1_time, 3),
            "data": {
                "kem_algorithm": KEM_ALG,
                "kem_pk_size": f"{len(self.kem_pk)} bytes",
                "kem_pk_preview": kem_pk_hex[:48],
                "client_random": client_random.hex()[:32],
                "server_random": server_random.hex()[:32],
                "auth_note": "Local ML-KEM component demonstration only; no remote server identity authenticated",
            }
        })

        # ── Step 2: Local KEM encapsulation ──────────────────────
        t0 = time.perf_counter()
        client_kem = oqs.KeyEncapsulation(KEM_ALG)
        ciphertext, shared_secret_client = client_kem.encap_secret(self.kem_pk)
        step2_time = (time.perf_counter() - t0) * 1000
        steps.append({
            "step": 2,
            "name": "LocalKEMEncapsulation",
            "description": (
                f"Local demonstration encapsulates using its locally generated {KEM_ALG} public key"
            ),
            "direction": "local demonstration",
            "duration_ms": round(step2_time, 3),
            "data": {
                "operation": "KEM Encapsulation (REAL)",
                "algorithm": KEM_ALG,
                "ciphertext_size": f"{len(ciphertext)} bytes",
                "shared_secret_size": f"{len(shared_secret_client)} bytes",
                "ciphertext_preview": ciphertext.hex()[:48],
            }
        })

        # ── Step 3: Local KEM decapsulation and secret comparison ──
        t0 = time.perf_counter()
        shared_secret_server = self._kem.decap_secret(ciphertext)
        
        # Transcript for Finished MAC
        transcript = client_random + server_random + self.kem_pk + ciphertext
        transcript_hash = hashlib.sha3_256(transcript).digest()
        
        # Derive channel key (simplified for simulation)
        # In real KEMTLS, this would be HKDF(shared_secret, salt, transcript_hash)
        
        step3_time = (time.perf_counter() - t0) * 1000
        secrets_match = (shared_secret_client == shared_secret_server)
        
        steps.append({
            "step": 3,
            "name": "LocalKEMDecapsulation",
            "description": (
                "The local demonstration decapsulates the ciphertext and "
                "compares the client-side and server-side shared secrets. "
                "No Finished message is sent to or verified by an independent peer."
            ),
            "direction": "local demonstration",
            "duration_ms": round(step3_time, 3),
            "data": {
                "operation": "KEM Decapsulation (REAL; local demonstration only)",
                "shared_secret_match": secrets_match,
                "transcript_hash_constructed": "SHA3-256(client_random || server_random || kem_pk || ciphertext)",
                "finished_mac": "NOT IMPLEMENTED",
                "implicit_auth": "NOT ESTABLISHED",
                "note": (
                    "This is a single-process key-agreement demonstration. "
                    "No keyed Finished MAC is computed or verified, and no "
                    "remote peer identity is authenticated."
                )
            }
        })

        total_time = (time.perf_counter() - total_start) * 1000

        return {
            "success": secrets_match,
            "protocol": "ML-KEM key-exchange demonstration (not complete KEMTLS)",
            "kem_algorithm": KEM_ALG,
            "symmetric_cipher": "AES-256-GCM",
            "total_duration_ms": round(total_time, 3),
            "steps": steps,
            "nist_security_level": 3,
            "real_crypto": True,
            "protocol_complete": False,
            "finished_mac_implemented": False,
            "server_authenticated": False,
            "success_meaning": "Local client/server shared-secret comparison only; not peer authentication.",
            "mutual_auth": False,
            "forward_secrecy": False, # Basic KEMTLS with long-term key has limited FS unless ephemeral keys are added
            "_shared_secret": shared_secret_server.hex(),
            "client_random": client_random.hex(),
            "server_random": server_random.hex(),
        }

    def perform_handshake_with_client_auth(self) -> dict:
        """
        Demonstrate a second, local ML-KEM key exchange.

        SECURITY LIMITATION:
        Both encapsulation and decapsulation occur inside this process. The
        server does not receive and verify a client Finished/key-confirmation
        message. Therefore this method does NOT establish mutual authentication
        and must not be described as a completed KEMTLS-PDK handshake.
        """
        base_result = self.perform_handshake()
        if not base_result["success"]:
            return base_result

        server_shared_secret = base_result["_shared_secret"]
        steps = base_result["steps"][:]
        total_start = time.perf_counter()

        # ── Step 4: Client generates ephemeral KEM keypair ─────────
        t0 = time.perf_counter()
        client_auth_kem = oqs.KeyEncapsulation(KEM_ALG)
        client_auth_pk = client_auth_kem.generate_keypair()
        step4_time = (time.perf_counter() - t0) * 1000
        steps.append({
            "step": 4,
            "name": "ClientAuthKeyExchange",
            "description": f"Local demo generates an ephemeral client KEM public key ({KEM_ALG}); no remote client authentication occurs",
            "direction": "client → server",
            "duration_ms": round(step4_time, 3),
            "data": {
                "operation": "Mutual Auth KEM Keygen (REAL)",
                "algorithm": KEM_ALG,
                "client_kem_pk_size": f"{len(client_auth_pk)} bytes",
            }
        })

        # ── Step 5: Server encapsulates to client's KEM public key ──
        t0 = time.perf_counter()
        server_client_kem = oqs.KeyEncapsulation(KEM_ALG)
        client_ciphertext, server_client_secret = server_client_kem.encap_secret(client_auth_pk)
        step5_time = (time.perf_counter() - t0) * 1000
        steps.append({
            "step": 5,
            "name": "LocalPeerKeyAgreementDemo",
            "description": "The local demonstration encapsulates to a locally generated client key; this does not authenticate a remote client.",
            "direction": "local demonstration",
            "duration_ms": round(step5_time, 3),
            "data": {
                "operation": "Mutual Auth Encapsulation (REAL)",
                "client_ciphertext_size": f"{len(client_ciphertext)} bytes",
            }
        })

        # ── Step 6: Client decapsulates, derive blended session key ─
        t0 = time.perf_counter()
        client_secret = client_auth_kem.decap_secret(client_ciphertext)
        blended_key = hashlib.sha3_256(server_shared_secret.encode() + client_secret).digest()
        mutual_success = (client_secret == server_client_secret)
        step6_time = (time.perf_counter() - t0) * 1000
        steps.append({
            "step": 6,
            "name": "MutualBind",
            "description": (
                "The local demo compares the client-decapsulated secret with "
                "the server's locally held secret. This is key-agreement "
                "consistency checking, not proof of client identity to a server."
            ),
            "direction": "client",
            "duration_ms": round(step6_time, 3),
            "data": {
                "operation": "Local KEM secret comparison and key blending (SHA3-256)",
                "mutual_auth_success": False,
                "shared_secret_match": mutual_success,
                "authentication_status": "NOT ESTABLISHED",
                "channel_cipher": "AES-256-GCM",
            }
        })

        extra_ms = step4_time + step5_time + step6_time

        return {
            "success": mutual_success,
            "protocol": "Local bidirectional KEM key-agreement demonstration (not authenticated KEMTLS-PDK)",
            "kem_algorithm": KEM_ALG,
            "symmetric_cipher": "AES-256-GCM",
            "total_duration_ms": round(base_result["total_duration_ms"] + extra_ms, 3),
            "steps": steps,
            "nist_security_level": 3,
            "real_crypto": True,
            "protocol_complete": False,
            "mutual_auth": False,
            "mutual_auth_demo": True,
            "authentication_status": "NOT ESTABLISHED",
            "shared_secret_match": mutual_success,
            "success_meaning": "Local key-agreement comparison only; no client authentication proof was verified by a remote server.",
            "_shared_secret": blended_key.hex(),
        }




class _TokenKeyFileLock:
    """Cross-platform exclusive lock for token key creation/loading."""

    def __init__(self, path: Path):
        self.path = path
        self.handle = None

    def __enter__(self):
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        self.handle = os.fdopen(fd, "r+b", buffering=0)
        try:
            if os.name == "nt":
                import msvcrt
                self.handle.seek(0, os.SEEK_END)
                if self.handle.tell() == 0:
                    self.handle.write(b"0")
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
        except Exception:
            self.handle.close()
            self.handle = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.handle is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    self.handle.seek(0)
                    msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            finally:
                self.handle.close()
                self.handle = None

# ═══════════════════════════════════════════════════════════════════════
#  PQ Token Service (OIDC-compatible JWT with REAL signatures)
# ═══════════════════════════════════════════════════════════════════════

class PQTokenService:
    """Issue ML-DSA-signed tokens with a persistent signing identity.

    Set QUANTUMSHIELD_TOKEN_SIGNING_KEY_FILE to a file on persistent private
    storage in hosted deployments. The file contains ML-DSA and ML-KEM private
    key material; it must never be committed to Git or exposed to clients.
    """

    def __init__(
        self,
        issuer: str = "https://quantumshield.local",
        key_file: str | os.PathLike[str] | None = None,
    ):
        self.issuer = issuer
        self._jwt_alg = "ML-DSA-65"
        configured = os.environ.get("QUANTUMSHIELD_TOKEN_SIGNING_KEY_FILE", "").strip()
        selected = key_file or configured or str(
            Path.home() / ".quantumshield" / "oidc_token_signing_keys.json"
        )
        self.key_file = Path(selected).expanduser().absolute()
        repository_root = Path(__file__).resolve().parents[1]
        try:
            self.key_file.relative_to(repository_root)
        except ValueError:
            pass
        else:
            raise RuntimeError(
                "OIDC token-signing private keys must be stored outside the Git repository"
            )

        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if self.key_file.is_symlink():
            raise RuntimeError("OIDC token-signing key path must not be a symbolic link")
        if os.name != "nt":
            os.chmod(self.key_file.parent, 0o700)

        lock_path = self.key_file.with_suffix(self.key_file.suffix + ".lock")
        with _TokenKeyFileLock(lock_path):
            if self.key_file.exists():
                self._sig, self.sig_pk, self._kem, self._kem_pk = self._load_keys()
            else:
                self._sig, self.sig_pk, self._kem, self._kem_pk = self._create_keys()

        # A deterministic KID ensures that JWT headers and JWKS remain stable
        # across server restarts while the same private key is retained.
        self.sig_pk_id = hashlib.sha256(self.sig_pk).hexdigest()[:16]

    def _write_key_file(self, payload: dict) -> None:
        encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        fd, temp_name = tempfile.mkstemp(
            prefix=self.key_file.name + ".", suffix=".tmp", dir=str(self.key_file.parent)
        )
        temp_path = Path(temp_name)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, self.key_file)
            if os.name != "nt":
                os.chmod(self.key_file, 0o600)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            temp_path.unlink(missing_ok=True)
            raise

    def _create_keys(self):
        signer = oqs.Signature(SIG_ALG)
        sig_public = signer.generate_keypair()
        sig_secret = signer.export_secret_key()
        kem = oqs.KeyEncapsulation(KEM_ALG)
        kem_public = kem.generate_keypair()
        kem_secret = kem.export_secret_key()

        if not sig_public or not sig_secret or not kem_public or not kem_secret:
            raise RuntimeError("liboqs did not return a complete OIDC signing/KEM key pair")

        payload = {
            "format_version": 1,
            "signature_algorithm": SIG_ALG,
            "signature_public_key_hex": sig_public.hex(),
            "signature_secret_key_hex": sig_secret.hex(),
            "kem_algorithm": KEM_ALG,
            "kem_public_key_hex": kem_public.hex(),
            "kem_secret_key_hex": kem_secret.hex(),
        }
        self._write_key_file(payload)
        return signer, sig_public, kem, kem_public

    def _load_keys(self):
        if self.key_file.is_symlink() or not self.key_file.is_file():
            raise RuntimeError("OIDC token-signing key path must be a regular non-symlink file")
        if os.name != "nt":
            os.chmod(self.key_file, 0o600)
            mode = stat.S_IMODE(self.key_file.stat().st_mode)
            if mode & 0o077:
                raise RuntimeError("OIDC token-signing key file permissions must be 0600")

        try:
            payload = json.loads(self.key_file.read_text(encoding="utf-8"))
            if payload.get("format_version") != 1:
                raise ValueError("unsupported key-file format")
            if payload.get("signature_algorithm") != SIG_ALG:
                raise ValueError("signature algorithm does not match this installation")
            sig_public = bytes.fromhex(payload["signature_public_key_hex"])
            sig_secret = bytes.fromhex(payload["signature_secret_key_hex"])
            if payload.get("kem_algorithm") != KEM_ALG:
                raise ValueError("KEM algorithm does not match this installation")
            kem_public = bytes.fromhex(payload["kem_public_key_hex"])
            kem_secret = bytes.fromhex(payload["kem_secret_key_hex"])
        except Exception as exc:
            raise RuntimeError(f"Unable to load OIDC token-signing key file: {exc}") from exc

        if not all((sig_public, sig_secret, kem_public, kem_secret)):
            raise RuntimeError("OIDC token-signing key file contains an empty key")

        signer = oqs.Signature(SIG_ALG, secret_key=sig_secret)
        challenge = b"QuantumShield OIDC token-signing key self-test v1"
        signature = signer.sign(challenge)
        sig_verifier = oqs.Signature(SIG_ALG)
        if not sig_verifier.verify(challenge, signature, sig_public):
            raise RuntimeError("Stored ML-DSA token key pair failed self-test")

        kem = oqs.KeyEncapsulation(KEM_ALG, secret_key=kem_secret)
        probe = oqs.KeyEncapsulation(KEM_ALG)
        try:
            ciphertext, probe_secret = probe.encap_secret(kem_public)
            stored_secret = kem.decap_secret(ciphertext)
            if not hmac.compare_digest(probe_secret, stored_secret):
                raise RuntimeError("Stored OIDC KEM public/private key pair failed self-test")
        finally:
            probe.free()

        return signer, sig_public, kem, kem_public

    def _sign(self, data: bytes) -> bytes:
        return self._sig.sign(data)

    def _verify(self, data: bytes, signature: bytes) -> bool:
        verifier = oqs.Signature(SIG_ALG)
        try:
            return verifier.verify(data, signature, self.sig_pk)
        except: return False

    def create_id_token(self, subject: str, audience: str, nonce: str = None,
                        at_hash: str = None, session_hash: str = None) -> dict:
        now = int(time.time())
        header = {"alg": self._jwt_alg, "x-pq-alg": "id-ml-dsa-65", "typ": "JWT", "kid": self.sig_pk_id}
        payload = {"iss": self.issuer, "sub": subject, "aud": audience, "iat": now, "exp": now + 3600,
                   "auth_time": now, "name": subject.capitalize(), "email": f"{subject}@quantumshield.local"}
        if nonce: payload["nonce"] = nonce
        if at_hash: payload["at_hash"] = at_hash
        if session_hash: payload["cnf"] = {"jkt": session_hash}
        h = _b64url(json.dumps(header).encode()); p = _b64url(json.dumps(payload).encode())
        signing_input = f"{h}.{p}"
        signature_bytes = self._sign(signing_input.encode())
        sig = _b64url(signature_bytes)
        return {
            "token": f"{signing_input}.{sig}",
            "header": header,
            "payload": payload,
            "signature_algorithm": SIG_ALG,
            "signature_size": f"{len(signature_bytes)} bytes",
            "signature_preview": sig[:48],
        }

    def create_access_token(self, subject: str, scope: str = "openid profile email", session_hash: str = None) -> dict:
        now = int(time.time()); header = {"alg": self._jwt_alg, "x-pq-alg": "id-ml-dsa-65", "typ": "at+jwt", "kid": self.sig_pk_id}
        payload = {"iss": self.issuer, "sub": subject, "scope": scope, "iat": now, "exp": now + 3600, "jti": os.urandom(16).hex()}
        if session_hash: payload["cnf"] = {"jkt": session_hash}
        h = _b64url(json.dumps(header).encode()); p = _b64url(json.dumps(payload).encode())
        signing_input = f"{h}.{p}"; signature_bytes = self._sign(signing_input.encode()); sig = _b64url(signature_bytes)
        return {"token": f"{signing_input}.{sig}", "header": header, "payload": payload}

    def get_jwks(self) -> dict:
        return {
            "keys": [
                {"kty": "PQC", "alg": self._jwt_alg, "use": "sig", "kid": self.sig_pk_id, "x": _b64url(self.sig_pk)},
                {"kty": "PQC-KEM", "alg": KEM_ALG, "use": "enc", "kid": self.sig_pk_id + "-kem", "x": _b64url(self._kem_pk)}
            ]
        }

    def verify_token(self, token: str) -> dict:
        """Verify this service's ML-DSA JWT and its required issuer/time claims."""
        try:
            if not isinstance(token, str) or len(token) > 131072:
                return {"valid": False}
            parts = token.split(".")
            if len(parts) != 3 or not all(parts):
                return {"valid": False}

            header = json.loads(_b64url_decode(parts[0]))
            payload = json.loads(_b64url_decode(parts[1]))
            if not isinstance(header, dict) or not isinstance(payload, dict):
                return {"valid": False}
            if header.get("alg") != self._jwt_alg or header.get("kid") != self.sig_pk_id:
                return {"valid": False}
            if header.get("typ") not in {"JWT", "at+jwt"}:
                return {"valid": False}

            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            signature_bytes = _b64url_decode(parts[2])
            if not self._verify(signing_input, signature_bytes):
                return {"valid": False}

            now = int(time.time())
            issued_at = payload.get("iat")
            expires_at = payload.get("exp")
            if payload.get("iss") != self.issuer:
                return {"valid": False}
            if not isinstance(payload.get("sub"), str) or not payload["sub"]:
                return {"valid": False}
            if isinstance(issued_at, bool) or not isinstance(issued_at, int):
                return {"valid": False}
            if isinstance(expires_at, bool) or not isinstance(expires_at, int):
                return {"valid": False}
            if issued_at > now + 60 or expires_at <= now or expires_at <= issued_at:
                return {"valid": False}

            payload["valid"] = True
            return payload
        except (ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError):
            return {"valid": False}
        except Exception:
            return {"valid": False}

    def verify_access_token(self, token: str) -> dict:
        """Verify an ML-DSA access token, rejecting ID tokens and other JWT types."""
        claims = self.verify_token(token)
        if not isinstance(claims, dict) or claims.get("valid") is not True:
            return {"valid": False}
        try:
            parts = token.split(".")
            header = json.loads(_b64url_decode(parts[0]))
        except Exception:
            return {"valid": False}
        if not isinstance(header, dict) or header.get("typ") != "at+jwt":
            return {"valid": False}
        scope = claims.get("scope")
        token_id = claims.get("jti")
        if not isinstance(scope, str) or "openid" not in scope.split():
            return {"valid": False}
        if not isinstance(token_id, str) or len(token_id) < 16:
            return {"valid": False}
        return claims

    def sign_document(self, payload_dict: dict) -> dict:
        protected = {"alg": self._jwt_alg, "kid": self.sig_pk_id}; p_base64 = _b64url(json.dumps(protected).encode())
        payload_b64 = _b64url(json.dumps(payload_dict).encode()); signing_input = f"{p_base64}.{payload_b64}"
        sig_bytes = self._sign(signing_input.encode())
        return {"payload": payload_b64, "protected": p_base64, "signature": _b64url(sig_bytes)}
