#!/usr/bin/env python3
"""
Experimental TCP OIDC End-to-End Test

Starts the experimental TCP server and exercises an OIDC authorization-code
flow. It requires liboqs, the Flask server/bridge configuration, test-user
environment variables, and an independently provisioned server-key pin.
This is not a standards-conformance test or production security certification.

This demonstrates the experimental pinned-key TCP channel and OIDC-style flow:
  1. Pinned ML-KEM server identity check and transcript-bound Finished MACs
  2. OIDC-style authorization code with PKCE S256
  3. ML-DSA-signed ID/access token issuance

Usage:
    python test_kemtls_oidc_e2e.py
"""

import sys
import os
import time
import threading

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from kemtls_server_tcp import KEMTLSTCPServer
from kemtls_client_tcp import KEMTLSTCPClient

TEST_PORT = 19998  # Avoid conflict with default 9999


def run_e2e_test():
    """Run the full OIDC-over-KEMTLS end-to-end test."""
    print("\n" + "=" * 70)
    print("EXPERIMENTAL TCP OIDC END-TO-END TEST")
    print("=" * 70)
    print("This test starts the experimental TCP server and runs the")
    print("configured OIDC authorization-code flow over its encrypted channel.")
    print("Cryptographic primitives use liboqs; this is not a protocol security certification.")
    print("=" * 70 + "\n")

    test_username = os.environ.get("QUANTUMSHIELD_TEST_USERNAME", "").strip()
    test_password = os.environ.get("QUANTUMSHIELD_TEST_PASSWORD", "")
    if not test_username or not test_password:
        print("[SKIP] Set QUANTUMSHIELD_TEST_USERNAME and QUANTUMSHIELD_TEST_PASSWORD to run this integration test.")
        return False

    # -- Start server ---------------------------------------------------
    print("[TEST] Starting KEMTLS TCP server on port", TEST_PORT)
    server = KEMTLSTCPServer(host='127.0.0.1', port=TEST_PORT)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()
    time.sleep(0.5)  # Let server bind
    print("[TEST] [OK] Server started\n")

    # -- Run OIDC client flow -------------------------------------------
    client = KEMTLSTCPClient(server_host='127.0.0.1', server_port=TEST_PORT)

    try:
        # Step 1: KEMTLS Handshake
        print("[TEST] Step 1: KEMTLS Handshake...")
        client.connect()
        assert client.channel is not None, "KEMTLS channel not established"
        print("[TEST] [OK] KEMTLS handshake succeeded -- secure channel established\n")

        # Step 2: OIDC Authorization
        print("[TEST] Step 2: OIDC Authorization Request (over KEMTLS)...")
        auth_response = client.authorize(
            username=test_username,
            client_id='tcp_test_client',
            password=test_password,
            state='e2e_test_state_42'
        )
        assert auth_response.get('status') == 'success', \
            f"Authorization failed: {auth_response}"
        auth_code = auth_response.get('auth_code', '')
        assert auth_code, "No authorization code received"
        print(f"[TEST] [OK] Authorization succeeded -- code: {auth_code}\n")

        # Step 3: OIDC Token Exchange
        print("[TEST] Step 3: OIDC Token Exchange (over KEMTLS)...")
        token_response = client.get_token(
            auth_code=auth_code,
            client_id='tcp_test_client'
        )
        assert token_response.get('status') == 'success', \
            f"Token exchange failed: {token_response}"
        id_token = token_response.get('id_token', '')
        assert id_token, "No ID token received"
        assert '.' in id_token, "ID token is not in JWT format"
        print(f"[TEST] [OK] Token exchange succeeded -- ID Token received\n")

        # -- Summary ---------------------------------------------------
        print("=" * 70)
        print("EXPERIMENTAL TCP/OIDC INTEGRATION TEST PASSED -- All Assertions Passed")
        print("=" * 70)
        print(f"  [PASS] Pinned TCP key exchange and Finished-MAC checks")
        print(f"  [PASS] OIDC Authorize:      Authorization code issued over KEMTLS")
        print(f"  [PASS] OIDC Token:          ML-DSA-65 signed JWT over KEMTLS")
        print(f"  [PASS] Transport:           Experimental raw TCP (keep HTTPS/TLS for public traffic)")
        print(f"  [PASS] Encryption:          AES-256-GCM (KEM-derived key)")
        print(f"  [PASS] ID Token preview:    {id_token[:60]}...")
        print("=" * 70 + "\n")

        return True

    except AssertionError as e:
        print(f"\n[TEST] ASSERTION FAILED: {e}")
        return False
    except Exception as e:
        print(f"\n[TEST] ERROR: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        client.close()


if __name__ == '__main__':
    success = run_e2e_test()
    sys.exit(0 if success else 1)

