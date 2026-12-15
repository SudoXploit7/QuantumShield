"""Persistent server KEM identity for the QuantumShield TCP handshake.

The server identity is a long-term ML-KEM public key. Clients MUST pin that
public key out-of-band before sending a KEM ciphertext. The private key is
stored outside the repository in a file with restrictive permissions.

This module is a project prototype, not a substitute for an independently
reviewed production KEMTLS implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import oqs
from oqs import KeyEncapsulation


_enabled_kems = set(oqs.get_enabled_kem_mechanisms())
KEM_ALG = "ML-KEM-768" if "ML-KEM-768" in _enabled_kems else "Kyber768"

if KEM_ALG not in _enabled_kems:
    raise RuntimeError(
        "Neither ML-KEM-768 nor Kyber768 is enabled in the installed liboqs build"
    )


def _default_key_path() -> Path:
    configured = os.environ.get("QUANTUMSHIELD_TCP_KEM_KEY_FILE", "").strip()
    if configured:
        return Path(configured).expanduser().absolute()
    return (Path.home() / ".quantumshield" / "tcp_kem_identity.json").resolve()


class _ExclusiveFileLock:
    """Small cross-platform advisory lock around identity-file creation."""

    def __init__(self, path: Path):
        self.path = path
        self.handle = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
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


class KEMTLSHandshake:
    """Owns the persistent server ML-KEM identity key and handshake helpers."""

    def __init__(self, key_file: str | os.PathLike[str] | None = None):
        self.key_file = Path(key_file).expanduser().absolute() if key_file else _default_key_path()
        repository_root = Path(__file__).resolve().parents[1]
        try:
            self.key_file.relative_to(repository_root)
        except ValueError:
            pass
        else:
            raise RuntimeError(
                "TCP KEM private identity must be stored outside the Git repository"
            )
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if self.key_file.is_symlink():
            raise RuntimeError("TCP KEM identity path must not be a symbolic link")
        if os.name != "nt":
            os.chmod(self.key_file.parent, 0o700)

        lock_path = self.key_file.with_suffix(self.key_file.suffix + ".lock")
        with _ExclusiveFileLock(lock_path):
            if self.key_file.exists():
                self.kem, self.server_pk = self._load_identity(self.key_file)
                self.identity_was_created = False
            else:
                self.kem, self.server_pk = self._create_identity(self.key_file)
                self.identity_was_created = True

        self.server_pk_hex = self.server_pk.hex()
        self.fingerprint = hashlib.sha256(self.server_pk).hexdigest()

    @staticmethod
    def _write_private_identity(path: Path, payload: dict[str, Any]) -> None:
        encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        fd, temp_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        temp_path = Path(temp_name)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, path)
            if os.name != "nt":
                os.chmod(path, 0o600)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    @classmethod
    def _create_identity(cls, path: Path):
        kem = KeyEncapsulation(KEM_ALG)
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
        if not isinstance(public_key, bytes) or not public_key:
            raise RuntimeError("liboqs failed to generate the TCP KEM public key")
        if not isinstance(secret_key, bytes) or not secret_key:
            raise RuntimeError("liboqs failed to export the TCP KEM private key")

        payload = {
            "format_version": 1,
            "algorithm": KEM_ALG,
            "public_key_hex": public_key.hex(),
            "secret_key_hex": secret_key.hex(),
        }
        cls._write_private_identity(path, payload)
        return kem, public_key

    @staticmethod
    def _validate_key_pair(kem, public_key: bytes) -> None:
        # Prove that the loaded private key corresponds to the stored public key.
        probe = KeyEncapsulation(KEM_ALG)
        try:
            ciphertext, probe_secret = probe.encap_secret(public_key)
            loaded_secret = kem.decap_secret(ciphertext)
            if not isinstance(probe_secret, bytes) or not isinstance(loaded_secret, bytes):
                raise RuntimeError("liboqs returned an invalid secret during identity validation")
            if not hmac.compare_digest(probe_secret, loaded_secret):
                raise RuntimeError(
                    "Stored TCP KEM public/private key pair does not match; refusing to start"
                )
        finally:
            probe.free()

    @classmethod
    def _load_identity(cls, path: Path):
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("TCP KEM identity path must be a regular, non-symlink file")
        if os.name != "nt":
            os.chmod(path, 0o600)
            mode = path.stat().st_mode & 0o777
            if mode & 0o077:
                raise RuntimeError("TCP KEM private-key file permissions must be 0600")

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload.get("format_version") != 1:
                raise ValueError("unsupported identity file format")
            if payload.get("algorithm") != KEM_ALG:
                raise ValueError("identity algorithm does not match configured KEM")
            public_key = bytes.fromhex(payload["public_key_hex"])
            secret_key = bytes.fromhex(payload["secret_key_hex"])
        except Exception as exc:
            raise RuntimeError(f"Unable to load TCP KEM identity file: {exc}") from exc

        if not public_key or not secret_key:
            raise RuntimeError("TCP KEM identity file contains an empty key")

        # liboqs-python 0.9.0 does not enforce all supplied key lengths,
        # so validate the exact lengths before constructing the native object.
        length_probe = KeyEncapsulation(KEM_ALG)
        try:
            expected_public_length = length_probe.details["length_public_key"]
            expected_secret_length = length_probe.details["length_secret_key"]
        finally:
            length_probe.free()
        if len(public_key) != expected_public_length:
            raise RuntimeError("TCP KEM identity public key has an invalid length")
        if len(secret_key) != expected_secret_length:
            raise RuntimeError("TCP KEM identity private key has an invalid length")

        kem = KeyEncapsulation(KEM_ALG, secret_key=secret_key)
        cls._validate_key_pair(kem, public_key)
        return kem, public_key

    def server_hello(self) -> dict[str, bytes | str]:
        return {"kem_pk": self.server_pk, "kem_algorithm": KEM_ALG}

    def client_encapsulate(self, server_kem_pk: bytes):
        client_kem = KeyEncapsulation(KEM_ALG)
        ciphertext, shared_secret = client_kem.encap_secret(server_kem_pk)
        return ciphertext, shared_secret

    def server_decapsulate(self, ciphertext: bytes) -> bytes:
        return self.kem.decap_secret(ciphertext)

    @staticmethod
    def finished(channel_key: bytes, transcript: bytes) -> bytes:
        import hmac as _hmac
        return _hmac.new(
            channel_key, b"server finished" + transcript, hashlib.sha3_256
        ).digest()

    @staticmethod
    def verify_finished(channel_key: bytes, transcript: bytes, mac: bytes) -> bool:
        return hmac.compare_digest(
            KEMTLSHandshake.finished(channel_key, transcript), mac
        )
