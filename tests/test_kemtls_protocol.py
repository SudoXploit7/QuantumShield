#!/usr/bin/env python3
"""
Local primitive/component test — not a KEMTLS protocol test.

Uses liboqs ML-KEM and ML-DSA primitives locally. This test does not establish
a network peer, independently trusted server identity, a Finished exchange,
forward secrecy, or OIDC conformance.
"""

import hashlib
import os
import time
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256

# ── Detect algorithm names ─────────────────────────────────────────
_enabled_kems = oqs.get_enabled_kem_mechanisms()
_enabled_sigs = oqs.get_enabled_sig_mechanisms()

KEM_ALG = "ML-KEM-768" if "ML-KEM-768" in _enabled_kems else "Kyber768"
SIG_ALG = "ML-DSA-65" if "ML-DSA-65" in _enabled_sigs else "Dilithium3"


class SecureChannel:
    """AES-256-GCM channel keyed from KEM shared secret via HKDF-SHA256 (RFC 5869).

    Uses HKDF for key derivation (not raw SHA-256) to match the production
    channel.py implementation and TLS 1.3 key schedule conventions (RFC 8446 §7.1).
    HKDF provides domain separation via the info label and is consistent with
    the KEMTLS paper's key schedule recommendation (Wiggers, IACR 2020/534).
    """
    def __init__(self, shared_secret: bytes):
        # Use HKDF-SHA256, consistent with kemtls/channel.py production code
        hkdf = HKDF(algorithm=SHA256(), length=32, salt=None,
                    info=b"kemtls v1 channel key")
        self.key = hkdf.derive(shared_secret)
        self.aes = AESGCM(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.aes.encrypt(nonce, plaintext, None)

    def decrypt(self, data: bytes) -> bytes:
        return self.aes.decrypt(data[:12], data[12:], None)


def test_kemtls_protocol():
    """
    Test local ML-KEM/ML-DSA primitives and AES-GCM channel round trips.
    This is not a peer-to-peer KEMTLS, server-authentication, or OIDC test.
    """
    print("\n" + "=" * 70)
    print("LOCAL PQ PRIMITIVE / CHANNEL DEMONSTRATION TEST")
    print("=" * 70)
    print(f"\nKEM Algorithm: {KEM_ALG}")
    print(f"SIG Algorithm: {SIG_ALG}")
    print(f"Symmetric:     AES-256-GCM")
    print()

    timings = {}

    # ── LOCAL KEY MATERIAL SETUP ──────────────────────────────────
    print("[LOCAL DEMO] Initializing ML-KEM and ML-DSA primitive objects...")
    t0 = time.perf_counter()

    server_kem = oqs.KeyEncapsulation(KEM_ALG)
    server_kem_pk = server_kem.generate_keypair()

    server_sig = oqs.Signature(SIG_ALG)
    server_sig_pk = server_sig.generate_keypair()

    timings['server_keygen'] = (time.perf_counter() - t0) * 1000
    print(f"[LOCAL DEMO] Generated KEM public key: {len(server_kem_pk)} bytes ({KEM_ALG})")
    print(f"[LOCAL DEMO] Generated signature public key: {len(server_sig_pk)} bytes ({SIG_ALG})")
    print(f"[LOCAL DEMO] Key-generation time: {timings['server_keygen']:.3f} ms")

    # ── STEP 1: Server sends public keys ──────────────────────────
    print("\n" + "-" * 70)
    print("STEP 1: LOCAL KEM PUBLIC-KEY GENERATION")
    print("-" * 70)
    print(f"[LOCAL DEMO] KEM public key: {len(server_kem_pk)} bytes")
    print(f"[LOCAL DEMO] Signature public key: {len(server_sig_pk)} bytes")

    # ── STEP 2: Client performs KEM encapsulation ─────────────────
    print("\n" + "-" * 70)
    print("STEP 2: LOCAL KEM ENCAPSULATION (Real ML-KEM-768)")
    print("-" * 70)

    t0 = time.perf_counter()
    client_kem = oqs.KeyEncapsulation(KEM_ALG)
    ciphertext, client_shared_secret = client_kem.encap_secret(server_kem_pk)
    timings['encap'] = (time.perf_counter() - t0) * 1000

    print(f"[LOCAL DEMO] Encapsulated with REAL {KEM_ALG}")
    print(f"         Ciphertext: {len(ciphertext)} bytes")
    print(f"         Shared secret: {len(client_shared_secret)} bytes")
    print(f"         Time: {timings['encap']:.3f} ms")
    print(f"[LOCAL DEMO] Ciphertext generated locally")

    # ── STEP 3: Server decapsulates ───────────────────────────────
    print("\n" + "-" * 70)
    print("STEP 3: LOCAL KEM DECAPSULATION (Real ML-KEM-768)")
    print("-" * 70)

    t0 = time.perf_counter()
    server_shared_secret = server_kem.decap_secret(ciphertext)
    timings['decap'] = (time.perf_counter() - t0) * 1000

    secrets_match = (client_shared_secret == server_shared_secret)
    print(f"[LOCAL DEMO] Decapsulated with REAL {KEM_ALG}")
    print(f"         Shared secret: {len(server_shared_secret)} bytes")
    print(f"         Secrets match: {secrets_match}")
    print(f"         Time: {timings['decap']:.3f} ms")

    assert secrets_match, "FATAL: Shared secrets do not match!"

    # ── STEP 4: Local ML-DSA signature primitive consistency check ─
    print("\n" + "-" * 70)
    print(f"STEP 4: LOCAL SIGNATURE PRIMITIVE CONSISTENCY CHECK (Real {SIG_ALG})")
    print("-" * 70)

    # Local transcript-like data used only for a signature consistency test
    transcript = server_kem_pk + server_sig_pk + ciphertext
    transcript_hash = hashlib.sha3_256(transcript).digest()

    t0 = time.perf_counter()
    signature = server_sig.sign(transcript_hash)
    timings['sign'] = (time.perf_counter() - t0) * 1000

    print(f"[LOCAL DEMO] Signed test bytes with REAL {SIG_ALG}")
    print(f"         Transcript hash: SHA3-256({len(transcript)} bytes)")
    print(f"         Signature: {len(signature)} bytes")
    print(f"         Time: {timings['sign']:.3f} ms")
    print(f"[LOCAL DEMO] Passing signature bytes to local verifier")

    # ── STEP 5: Local ML-DSA signature verification ───────────────
    print("\n" + "-" * 70)
    print(f"STEP 5: LOCAL SIGNATURE VERIFICATION (Real {SIG_ALG})")
    print("-" * 70)

    t0 = time.perf_counter()
    verifier = oqs.Signature(SIG_ALG)
    verified = verifier.verify(transcript_hash, signature, server_sig_pk)
    timings['verify'] = (time.perf_counter() - t0) * 1000

    # A failed cryptographic verification MUST fail the test.
    # Pytest ignores a test function's return value, so never return False here.
    if not verified:
        raise AssertionError(f"FATAL: {SIG_ALG} signature verification failed")

    print(f"[LOCAL DEMO] ✓ Signature verified with REAL {SIG_ALG}")
    print("[CLIENT] Signature verified against the locally generated public key; no server identity is authenticated")

    print(f"         Time: {timings['verify']:.3f} ms")

    # ── STEP 6: Create secure channel ─────────────────────────────
    print("\n" + "-" * 70)
    print("STEP 6: SECURE CHANNEL ESTABLISHMENT (AES-256-GCM)")
    print("-" * 70)
    client_channel = SecureChannel(client_shared_secret)
    server_channel = SecureChannel(server_shared_secret)

    print(f"[LOCAL DEMO] Created AES-256-GCM channel from KEM secret")
    print(f"[LOCAL DEMO] Created AES-256-GCM channel from KEM secret")
    print(f"✓ Local KEM shared-secret and channel round-trip checks completed")

    # ── STEP 7: Test encrypted application data ───────────────────
    print("\n" + "-" * 70)
    print("STEP 7: OPAQUE TEST-PAYLOAD ENCRYPTION ROUND TRIP")
    print("-" * 70)

    # Authorization request
    auth_request = b'{"type":"AUTHORIZE","username":"alice","client_id":"demo"}'
    encrypted_request = client_channel.encrypt(auth_request)
    print(f"[LOCAL DEMO] Encrypted sample JSON request: {len(encrypted_request)} bytes")

    decrypted_request = server_channel.decrypt(encrypted_request)
    print(f"[LOCAL DEMO] Decrypted: {decrypted_request.decode()}")
    assert decrypted_request == auth_request

    # Authorization response
    auth_response = b'{"type":"AUTHORIZE_RESPONSE","auth_code":"code123","status":"success"}'
    encrypted_response = server_channel.encrypt(auth_response)
    print(f"[LOCAL DEMO] Encrypted sample response: {len(encrypted_response)} bytes")

    decrypted_response = client_channel.decrypt(encrypted_response)
    print(f"[LOCAL DEMO] Decrypted: {decrypted_response.decode()}")
    assert decrypted_response == auth_response

    # Token request
    token_request = b'{"type":"TOKEN","auth_code":"code123","client_id":"demo"}'
    encrypted_token_req = client_channel.encrypt(token_request)
    print(f"\n[LOCAL DEMO] Encrypted sample token-request JSON: {len(encrypted_token_req)} bytes")

    decrypted_token_req = server_channel.decrypt(encrypted_token_req)
    print(f"[LOCAL DEMO] Decrypted: {decrypted_token_req.decode()}")
    assert decrypted_token_req == token_request

    token_response = b'{"type":"TOKEN_RESPONSE","id_token":"eyJ...","status":"success"}'
    encrypted_token_res = server_channel.encrypt(token_response)
    print(f"[LOCAL DEMO] Encrypted sample response: {len(encrypted_token_res)} bytes")

    decrypted_token_res = client_channel.decrypt(encrypted_token_res)
    print(f"[LOCAL DEMO] Decrypted: {decrypted_token_res.decode()}")
    assert decrypted_token_res == token_response

    # ── SUMMARY ───────────────────────────────────────────────────
    total_handshake = sum(timings.values())
    print("\n" + "=" * 70)
    print("LOCAL COMPONENT TEST COMPLETE — NOT A PROTOCOL AUTHENTICATION TEST")
    print("=" * 70)
    print(f"\n✓ Key Exchange:     {KEM_ALG} (REAL)")
    print(f"✓ Local signature primitive: {SIG_ALG} (REAL; no trusted server identity)")
    print(f"✓ Encryption:       AES-256-GCM")
    print(f"✓ Transcript Hash:  SHA3-256")
    print("✓ Forward secrecy: NOT ESTABLISHED by this local test")
    print("✓ OIDC flow: NOT TESTED by this local test")
    print("\nThis test does not replace TLS, authenticate a peer, or validate a KEMTLS protocol.")
    print(f"\n── Performance ──")
    print(f"  Server keygen:  {timings['server_keygen']:.3f} ms")
    print(f"  KEM Encap:      {timings['encap']:.3f} ms")
    print(f"  KEM Decap:      {timings['decap']:.3f} ms")
    print(f"  Signing:        {timings['sign']:.3f} ms")
    print(f"  Verification:   {timings['verify']:.3f} ms")
    print(f"  Total:          {total_handshake:.3f} ms")
    print(f"\n── Key/Message Sizes ──")
    print(f"  KEM public key:  {len(server_kem_pk)} bytes")
    print(f"  Sig public key:  {len(server_sig_pk)} bytes")
    print(f"  Ciphertext:      {len(ciphertext)} bytes")
    print(f"  Shared secret:   {len(client_shared_secret)} bytes")
    print(f"  Signature:       {len(signature)} bytes")
    print(f"  Total handshake: {len(server_kem_pk) + len(server_sig_pk) + len(ciphertext) + len(signature)} bytes")
    print("\n" + "=" * 70)



def explain_demo_scope():
    """Print the limitations of this in-process primitive demonstration."""
    print("\n" + "=" * 70)
    print("SCOPE AND LIMITATIONS")
    print("=" * 70)
    print("- ML-KEM encapsulation/decapsulation are exercised locally.")
    print("- ML-DSA signing/verification use a key generated in this same test.")
    print("- No independently provisioned server trust anchor is tested here.")
    print("- No network protocol, OIDC authorization server, or TLS replacement is tested.")
    print("- Forward secrecy is not established by this test.")
    print("Run the dedicated TCP identity and OIDC integration tests for those paths.")
    print("=" * 70)


def main() -> int:
    """Run the protocol test and return a process status code."""
    try:
        test_kemtls_protocol()
        explain_demo_scope()
        return 0
    except Exception as exc:
        print(f"\n[ERROR] Test failed: {exc}")
        import traceback
        traceback.print_exc()
        return 1

def test_main_returns_nonzero_when_protocol_check_fails(monkeypatch):
    def forced_failure():
        raise AssertionError("forced verification failure")

    monkeypatch.setattr(
        sys.modules[__name__],
        "test_kemtls_protocol",
        forced_failure,
    )

    assert main() == 1
if __name__ == '__main__':
    raise SystemExit(main())
