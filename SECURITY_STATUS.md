# QuantumShield security status (remediation candidate)

## Important scope limitation

QuantumShield is an experimental research prototype. It is **not** a production-ready TLS replacement, certified OIDC provider, or independently reviewed cryptographic protocol. Do not use real credentials or sensitive data in an untrusted deployment. Keep ordinary HTTPS/TLS enabled at every external boundary. A source-code remediation bundle or passing unit tests is not a security certification.

## Researcher report: five findings

1. **Finished-MAC overclaim in local `RealKEMTLS` demonstration:** the local method now explicitly reports that it does not implement a peer-to-peer Finished exchange or authenticate a remote server. This fixes the misleading success claim; it does not add a Finished exchange to this local demonstration.
2. **Protocol test false positives:** signature-verification failure raises an assertion; direct execution returns a failure exit status. The real liboqs test must still be executed in the project environment.
3. **Missing HTTP signature fields:** the HTTP adapter rejects missing, empty, malformed, or invalid authentication fields before decapsulation.
4. **Benchmark key-generation contamination:** ML-DSA signer/key setup is outside the timed extra Sign+Verify measurement. The current script is a primitive/component model only, not a complete protocol benchmark. Previous aggregate protocol figures are withdrawn.
5. **HTTP server-key substitution:** the HTTP adapter compares the response's ML-DSA key to an independently provisioned public-key pin. Deployment must preserve the matching private key and provision the pin independently.

## Additional code-level hardening

- HTTP client/server transcript construction and HKDF salt/info values are aligned in source.
- Native TCP client checks an out-of-band ML-KEM server public-key pin before encapsulation. The TCP identity uses a static long-term server key; this prototype does **not** provide forward secrecy.
- TCP handshake includes transcript-bound Finished MAC messages, but this is a custom experimental protocol and has not received independent cryptographic review.
- TCP-to-Flask requests are restricted to a narrow OIDC route allowlist and receive a private proxy token injected by the bridge. Flask checks loopback origin and the token.
- Authorization codes are short-lived, single-use, bound to client ID and exact redirect URI, and protected by PKCE S256. Nonce reservation is atomic within one process. For multi-worker deployments, replace in-memory code/nonce/session stores with a shared transactional store.
- Legacy direct TCP token issuance and UserInfo-by-username paths are disabled.
- OIDC token-signing keys and the Flask session secret support external persistent file/env configuration.
- Browser login uses P-256 ECDH to wrap a server-generated demonstration key. The browser does not perform ML-KEM; it is not post-quantum end-to-end.

## Required deployment configuration

Configure secrets outside Git:

- `QUANTUMSHIELD_INTERNAL_PROXY_TOKEN` — at least 32 characters; same value available to Flask and the TCP bridge.
- `QUANTUMSHIELD_FLASK_SECRET_KEY` — at least 32 bytes, or set `QUANTUMSHIELD_FLASK_SECRET_KEY_FILE`.
- `QUANTUMSHIELD_ADMIN_PASSWORD` — at least 12 characters; omit to disable administrator login.

Use private persistent storage or an external managed key service for:

- `QUANTUMSHIELD_HANDSHAKE_KEY_FILE`
- `QUANTUMSHIELD_TCP_KEM_KEY_FILE`
- `QUANTUMSHIELD_TOKEN_SIGNING_KEY_FILE`

Provision client pins independently, never from untrusted handshake responses:

- `QUANTUMSHIELD_SERVER_SIG_PK_HEX` — HTTP ML-DSA identity public-key pin.
- `QUANTUMSHIELD_TCP_SERVER_KEM_PK_HEX` — native TCP ML-KEM identity public-key pin.

The included Render Free configuration is for demonstration only: its filesystem is ephemeral and cannot provide durable file-backed identities. Use a plan with persistent storage or an external managed key store for stable identity keys. Never commit private keys, access tokens, or actual secrets.

## Browser path limitation

The browser does not implement ML-KEM. It uses P-256 ECDH and AES-GCM for demonstration key delivery, with standard HTTPS still required. The retired `/kemtls/browser-encap` endpoints are not an implementation of browser-side ML-KEM.

## Validation still required before disclosure closure

Run in the intended project environment with the required liboqs build and configured persistent key paths:

```bash
python -m compileall -q .
python -m pytest tests/test_oidc_security_helpers.py tests/test_http_proxy_policy.py -q
python -m pytest tests/test_kemtls_protocol.py -v
python -m pytest tests/test_kemtls_tcp_identity.py -v
python -m pytest tests/ -v
```

Then test HTTP and TCP pinned-key rejection, modified transcript rejection, HKDF agreement, proxy-token rejection, code replay, wrong client ID, wrong redirect URI, wrong PKCE verifier, expired code, nonce replay, token-signing key persistence, and browser key delivery over HTTPS. Record actual outputs. Obtain an independent cryptographic protocol review before claiming security or closing the report.
