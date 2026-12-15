# QuantumShield consolidated remediation candidate

This directory is a consolidated source candidate based on the uploaded `QuantumShield-main(20261215-061545).zip`. It includes previous changes plus this final documentation/browser/OIDC hardening pass. It is not a security certification or a guarantee of production readiness.

## Key files changed in this consolidated candidate

- `web_demo/server.py` — proxy authentication, fail-closed handshake handling, OIDC client/redirect/PKCE validation, atomic nonce reservation, browser key-delivery demo bounds and one-time browser sessions.
- `web_demo/oidc_security.py` — dependency-free OIDC validation helpers and nonce reservation.
- `web_demo/pq_crypto_real.py` — persistent token-signing identity support and honest local demo status.
- `kemtls_http_adapter.py` — required signature fields, independently provisioned ML-DSA key pin, aligned transcript/HKDF parameters.
- `kemtls/handshake.py`, `kemtls_server_tcp.py`, `kemtls_client_tcp.py` — persistent/pinned TCP ML-KEM identity, custom transcript Finished-MAC prototype, constrained proxy relay.
- `web_demo/http_proxy_policy.py` — HTTP request allowlist and trusted internal header injection.
- `metrics/benchmark.py`, `BENCHMARKS.md` — component-level benchmark methodology; old aggregate protocol results withdrawn.
- `tests/` — pure OIDC/proxy/security helper regression tests and updated protocol/test terminology.
- `README.md`, `SECURITY_STATUS.md`, browser templates/scripts — accurate limitations and deployment instructions.

## Render/deployment configuration

Required: `QUANTUMSHIELD_INTERNAL_PROXY_TOKEN`, `QUANTUMSHIELD_FLASK_SECRET_KEY` (or file), `QUANTUMSHIELD_ADMIN_PASSWORD` to enable admin login, and independently provisioned `QUANTUMSHIELD_SERVER_SIG_PK_HEX` / `QUANTUMSHIELD_TCP_SERVER_KEM_PK_HEX` for separate clients. Persist `QUANTUMSHIELD_HANDSHAKE_KEY_FILE`, `QUANTUMSHIELD_TCP_KEM_KEY_FILE`, `QUANTUMSHIELD_TOKEN_SIGNING_KEY_FILE` outside the repository. Render Free storage is ephemeral; a persistent volume or external managed key store is required for stable keys.

## Important security boundaries

- Browser login uses classical P-256 ECDH key wrapping; it is not browser-side ML-KEM or post-quantum end-to-end security.
- HTTP channel is a project-specific authenticated ML-KEM/ML-DSA exchange, not standard TLS/KEMTLS.
- TCP channel is a custom pinned-key ML-KEM + Finished-MAC prototype. Its static server KEM identity does not provide forward secrecy.
- In-memory authorization-code and nonce state is single-process only. Multi-worker deployments need a shared transactional store.
- OIDC conformance and cryptographic protocol review have not been completed. Keep standard HTTPS/TLS enabled.

## Validation status

Python syntax compilation and pure helper/proxy tests are run as part of this package preparation. Real liboqs cryptographic integration and live hosting validation must be run in the actual project environment before closing the researcher's disclosure report.
