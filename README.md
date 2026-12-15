# QuantumShield

**Experimental Post-Quantum OIDC Transport Prototype**

QuantumShield is an experimental research and learning prototype that explores ML-KEM-768, ML-DSA-65, AES-GCM and OIDC-style authorization flows. It contains local cryptographic demonstrations, an ML-KEM-pinned TCP prototype, and a browser key-delivery path that uses classical P-256 ECDH. It is **not a complete, independently validated KEMTLS/TLS implementation** and must not be used to protect production credentials or replace a standards-based TLS deployment.

The repository includes experiments inspired by [Wiggers (2020), IACR ePrint 2020/534](https://eprint.iacr.org/2020/534). The implementations are not a complete standards-compliant KEMTLS deployment: the browser path uses classical P-256 ECDH key delivery, the HTTP adapter uses an ML-DSA-authenticated ML-KEM exchange, and the native TCP path is a custom pinned-key/Finished-MAC prototype.

---

<img width="765" height="476" alt="Screenshot 2026-05-25 002611" src="https://github.com/user-attachments/assets/5168da5a-49c8-4889-aa62-edd902cbfe9b" />

---

## Security status

This repository is an experimental prototype, not production security software. Do not deploy it as a TLS replacement. Keep ordinary HTTPS/TLS enabled at the external edge, use test credentials only, provision all server identity pins out of band, and store private keys and secrets outside the repository. Security claims require a full test run and independent protocol review. See [SECURITY_STATUS.md](SECURITY_STATUS.md) and [.env.example](.env.example) for required configuration and known limitations.

## Table of Contents

- [How It Works](#how-it-works)
- [Architecture](#architecture)
- [Algorithms](#algorithms)
- [Performance](#performance)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Docker (recommended)](#docker-recommended)
  - [Local Setup](#local-setup)
- [Running the Demo](#running-the-demo)
- [API Reference](#api-reference)
- [Browser login limitations](#browser-login-limitations)
- [Tests](#tests)
- [Benchmarks](#benchmarks)
- [References](#references)

---

## How It Works

The native TCP prototype pins a long-term ML-KEM-768 server public key out of band and uses transcript-bound Finished MAC messages. This is an experimental protocol implementation and has not received an independent cryptographic review. The HTTP/browser paths have different trust and key-delivery properties and must not be presented as equivalent to a complete KEMTLS deployment. The TCP-to-Flask relay is restricted to a small allowlist of OIDC routes and rebuilds HTTP/1.1 requests before injecting its private loopback proxy token; it is not a general-purpose HTTP proxy.

**Handshake message sequence** (Wiggers 2020, §3, Fig. 1):

```
Client                                      Server
  |                                           |
  |<------ ServerHello (KEM public key) ------|
  |                                           |
  |------- ClientKEMCiphertext (encap) ------>|
  |                                           |
  |          [both derive channel key]        |
  |                                           |
  |<------- Finished (HMAC-SHA3-256 MAC) -----|
  |                                           |
  |   [OIDC flow over AES-256-GCM channel]    |
```

Once the channel is established, all OIDC traffic (authorization request, authorization code, token exchange, userinfo) is encrypted with AES-256-GCM keyed from the KEM shared secret via HKDF-SHA256.

OIDC ID Tokens are signed with **ML-DSA-65** (NIST FIPS 204). The experimental HTTP key exchange also uses an ML-DSA transcript signature; the native TCP prototype authenticates a pinned ML-KEM server identity and uses transcript-bound Finished MAC messages. These different paths must not be conflated or described as an independently validated KEMTLS/TLS protocol.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Client Side                              │
│                                                                 │
│  Browser / CLI / Test Client                                    │
│  ┌──────────────────┐   ┌─────────────────────────────────┐     │
│  │  login.js        │   │  kemtls_client_tcp.py           │     │
│  │  (P-256 key wrap)│   │  KEMTLSTCPSession               │     │
│  │  P-256 ECDH wrap  │   │  kemtls_http_adapter.py         │     │
│  └────────┬─────────┘   └──────────────┬────────────────── ┘    │
└───────────┼──────────────────────────── ┼───────────────────────┘
            │ HTTPS / TCP                 │ Raw TCP :9001
┌───────────┼─────────────────────────────┼───────────────────────┐
│           │          Server Side        │                       │
│  ┌────────▼────────────────────────┐   ┌▼────────────────────┐  │
│  │  web_demo/server.py (Flask)     │   │ kemtls_server_tcp.py│  │
│  │  :9000                          │   │ :9999 / :9001       │  │
│  │  /kemtls/browser-handshake      │   │ KEMTLSTCPServer     │  │
│  │  /kemtls/send                   │   │                     │  │
│  │  /oidc/authorize                │◄──┤ OIDC Bridge         │  │
│  │  /oidc/token                    │   │                     │  │
│  │  /oidc/userinfo                 │   └─────────────────────┘  │
│  └────────────────────────────────┘                             │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  kemtls/handshake.py     ·   kemtls/channel.py          │    │
│  │  KEMTLSHandshake             SecureChannel              │    │
│  │  ML-KEM-768 keygen/encap/decap   AES-256-GCM encrypt    │    │
│  └─────────────────────────────────────────────────────────┘    │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  web_demo/pq_crypto_real.py                             │    │
│  │  LocalKEMDemo ·   PQTokenService                        │    │
│  │  liboqs ML-KEM-768 + ML-DSA-65  (NIST FIPS 203/204)     │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

There are two transport paths:

| Path | Description | When to use |
|------|-------------|-------------|
| **Browser demonstration** | The browser uses P-256 ECDH to unwrap a server-generated demonstration key. The browser does not perform ML-KEM; this is not a post-quantum browser handshake. Keep HTTPS enabled. | Web UI |
| **TCP Native** | Experimental raw TCP prototype with an out-of-band pinned ML-KEM server key, KEM-derived channel key, and transcript-bound Finished MAC. It has not had independent protocol review and is not a TLS replacement. | CLI, programmatic clients |

---

<img width="929" height="475" alt="Screenshot 2026-05-25 002844" src="https://github.com/user-attachments/assets/fb1ef29e-a8cb-4562-8d6d-5abd54e19845" />

<img width="670" height="392" alt="Screenshot 2026-05-25 003340" src="https://github.com/user-attachments/assets/5f4a71e6-259d-4e5b-b9bc-b12745dd807f" />

<img width="935" height="445" alt="Screenshot 2026-05-25 003210" src="https://github.com/user-attachments/assets/a68f52d8-c06c-434f-8c48-d434b00555ed" />

<img width="434" height="432" alt="Screenshot 2026-05-25 003032" src="https://github.com/user-attachments/assets/6c20b010-7845-49b8-a9fe-ef2d4d4f12cb" />

---

## Algorithms

| Layer | Algorithm | Standard | Security Level |
|-------|-----------|----------|----------------|
| Key Encapsulation | ML-KEM-768 (Kyber768) | NIST FIPS 203 | Level 3 |
| Token Signing | ML-DSA-65 (Dilithium3) | NIST FIPS 204 | Level 3 |
| Symmetric Encryption | AES-256-GCM | NIST FIPS 197 | 256-bit |
| Key Derivation | HKDF-SHA256 | RFC 5869 | — |
| Transcript Binding | SHA3-256 | NIST FIPS 202 | 256-bit |

The cryptographic primitives in the executable demonstrations use [liboqs](https://github.com/open-quantum-safe/liboqs) via `liboqs-python`. This does not mean every workflow is a complete post-quantum protocol: the browser path uses P-256 ECDH for key delivery, and several local demonstrations are not peer-to-peer handshakes.

**Why SHA-256 inside HKDF and SHA3-256 for transcripts?** HKDF operates purely on symmetric material (the KEM shared secret); NIST's post-quantum requirements apply to public-key primitives. HKDF-SHA256 is used here to match the TLS 1.3 key schedule (RFC 8446 §7.1) and the KEMTLS paper's recommendation. SHA3-256 is used for handshake transcript binding to maintain domain separation from the KDF, consistent with Wiggers §3.

---

## Performance and benchmark status

Previously published aggregate protocol-comparison numbers have been withdrawn because the earlier methodology did not compare like-for-like protocol operations. `metrics/benchmark.py` now reports primitive timings and a clearly labelled component-operation model; it does not measure a complete KEMTLS or PQ-TLS protocol. Run the benchmark on the target machine and review the generated JSON before publishing any figures. Do not reuse the old 1.08 ms, 1.38 ms, 21.6% or 30% comparison claims.

<!-- SCREENSHOT PLACEHOLDER
     Place a screenshot of the comparison page here showing the side-by-side
     KEMTLS vs Classical TLS benchmark chart with the latency bars.
     Suggested filename: docs/screenshots/comparison.png
     Markdown: ![Protocol Comparison](docs/screenshots/comparison.png)
-->

---

## Project Structure

```
QuantumShield/
│
├── kemtls/                        # Experimental cryptographic building blocks
│   ├── handshake.py               # Persistent ML-KEM TCP server identity
│   └── channel.py                 # SecureChannel — AES-256-GCM over KEM shared secret
│
├── web_demo/                      # Interactive web application
│   ├── server.py                  # Flask app and experimental encrypted-channel endpoints
│   ├── pq_crypto_real.py          # Local ML-KEM demo + PQTokenService — liboqs wrapper
│   ├── tls_comparison_demo.py     # Classical TLS demo for side-by-side comparison
│   ├── static/
│   │   ├── login.js               # P-256 browser key-delivery demo + OIDC-style flow
│   │   ├── dashboard.js           # Live test runner + WebSocket updates
│   │   ├── comparison.js          # Protocol benchmark visualisation
│   │   └── particles.js           # Background canvas animation
│   └── templates/
│       ├── login.html             # Experimental browser login page
│       ├── dashboard.html         # Security test dashboard
│       ├── comparison.html        # KEMTLS vs TLS side-by-side
│       └── tls_login.html         # Classical TLS login (control)
│
├── kemtls_server_tcp.py           # Experimental pinned-key raw TCP KEM channel (port 9999)
├── kemtls_client_tcp.py           # Client for the experimental raw TCP channel
├── kemtls_http_adapter.py         # requests-compatible KEMTLS session wrapper
│
├── pq_crypto/
│   └── pq_jwt.py                  # ML-DSA-65 JWT issuance + verification
│
├── metrics/
│   └── benchmark.py               # Cryptographic benchmark suite
│
├── benchmark/
│   └── benchmark_compare.py       # Deprecated shim; protocol comparison withdrawn
│
├── scripts/
│   └── demo_flow.py               # End-to-end automated demonstration
│
├── tests/
│   ├── test_kemtls_protocol.py    # Protocol unit tests (real crypto)
│   ├── test_kemtls_oidc_e2e.py    # OIDC end-to-end tests
│   ├── test_kemtls_oidc_bridge_e2e.py  # TCP bridge integration tests
│   ├── test_auth.py               # Authentication tests
│   └── web_demo/                  # Web demo API + security tests
│
├── tls_simulation/                # Classical TLS simulation (control group)
├── dashboard/                     # State + event log files (runtime)
│
├── Dockerfile                     # Multi-stage build with liboqs from source
├── render.yaml                    # One-click Render.com deployment
└── web_demo/requirements.txt      # Python dependencies
```

---

## Getting Started

### Prerequisites

- Python 3.10+
- CMake 3.15+ and a C compiler (for building liboqs)
- Git

Or just use Docker — it handles the liboqs build automatically.

### Docker (recommended)

```bash
git clone https://github.com/<your-username>/QuantumShield.git
cd QuantumShield

docker build -t quantumshield .
docker run -p 9000:9000 quantumshield
```

Open [http://localhost:9000](http://localhost:9000).

> **Note:** `crypto.subtle` (used in the browser handshake) requires a secure context. Access the app via `http://localhost` — not via an IP address or a plain HTTP hostname. On Render, HTTPS is provided automatically.

### Local Setup

**1. Install liboqs**

```bash
git clone -b 0.10.0 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DOQS_USE_OPENSSL=OFF -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/usr/local ..
make -j$(nproc) && sudo make install
sudo ldconfig
cd ../..
```

**2. Install Python dependencies**

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r web_demo/requirements.txt
pip install gunicorn gevent gevent-websocket
```

**3. Start the server**

```bash
# Development
python web_demo/server.py

# Production (matches Docker CMD)
gunicorn -k gevent -w 1 --timeout 300 --bind 0.0.0.0:9000 --chdir web_demo "server:app"
```

Open [http://localhost:9000](http://localhost:9000). Configure a user with `QUANTUMSHIELD_ADMIN_PASSWORD` before attempting login; no default account password is provided.

---

## Running the Demo

**Web interface**

Navigate to `http://localhost:9000`. The landing page offers two paths:
- **Hybrid Login** — P-256 ECDH key-delivery wrapper, backend TCP identity-pinned exchange, and ML-DSA-65 signed ID Token display
- **Compare** — classical TLS demonstration page; legacy aggregate TLS-vs-KEMTLS protocol benchmark endpoints are disabled

**Programmatic (HTTP adapter)**

```python
import os
from kemtls_http_adapter import KEMTLSSession

session = KEMTLSSession("http://localhost:9000")
session.establish()                              # experimental ML-KEM/ML-DSA exchange

result = session.authorize(
    os.environ["QUANTUMSHIELD_DEMO_USERNAME"],
    os.environ["QUANTUMSHIELD_DEMO_PASSWORD"],
    client_id="quantumshield-client",
)
print(result["authorization"]["code"])           # OIDC authorization code

tokens = session.exchange_token(result["authorization"]["code"])
print(tokens["id_token"])                        # ML-DSA-65 signed JWT

session.close()
```

**Raw TCP (experimental pinned-key channel)**

```python
from kemtls_http_adapter import KEMTLSTCPSession

session = KEMTLSTCPSession(host="127.0.0.1", port=9999)
result = session.authorize(
    os.environ["QUANTUMSHIELD_DEMO_USERNAME"],
    os.environ["QUANTUMSHIELD_DEMO_PASSWORD"],
    client_id="tcp_test_client",
)
tokens  = session.exchange_token(result["authorization"]["code"])
session.close()
```

**End-to-end demo script**

```bash
# Start the server first, then in a second terminal:
python scripts/demo_flow.py
```

This runs local cryptographic demonstrations, an optional configured TCP OIDC integration flow, and component-operation benchmarks. It does not run a complete TLS/KEMTLS protocol comparison.

**Benchmark suite**

```bash
python metrics/benchmark.py
```

---

## API Reference

The application provides an OIDC-style authorization-code demonstration with client binding, redirect allowlists, PKCE S256, expiring single-use codes, and signed prototype tokens. It has not undergone OpenID Foundation conformance testing and must not be represented as a certified or production authorization server. The experimental channel endpoints handle key exchange and encrypted message relay.

### OIDC Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/.well-known/openid-configuration` | Discovery document |
| `GET` | `/oidc/jwks` | JSON Web Key Set (ML-DSA-65 public key) |
| `POST` | `/oidc/authorize` | Authorization endpoint (requires the authenticated local TCP proxy) |
| `POST` | `/oidc/token` | Token endpoint — returns ML-DSA-65 signed ID Token |
| `GET` | `/oidc/userinfo` | Userinfo endpoint |
| `POST` | `/oidc/logout` | Session logout |

### KEMTLS Channel Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/kemtls/handshake` | Experimental ML-KEM exchange authenticated by an independently pinned ML-DSA signing key (no Finished MAC in this HTTP path) |
| `POST` | `/kemtls/send` | Send encrypted OIDC payload over established channel |
| `POST` | `/kemtls/browser-handshake` | Server-generated demonstration key wrapped with P-256 ECDH; HTTPS required |
| `POST` | `/kemtls/browser-encap` | Retired endpoint (410); browser-side ML-KEM is not implemented |

### OIDC Discovery document excerpt

```json
{
  "issuer": "http://localhost:9000",
  "authorization_endpoint": "http://localhost:9000/oidc/authorize",
  "token_endpoint": "http://localhost:9000/oidc/token",
  "jwks_uri": "http://localhost:9000/oidc/jwks",
  "id_token_signing_alg_values_supported": ["ML-DSA-65"],
  "kem_algorithms_supported": ["ML-KEM-768"]
}
```

---

## Browser login limitations

The browser login page does **not** run ML-KEM in the browser. It creates an ephemeral P-256 ECDH key pair using Web Crypto. The server generates a demonstration key using an ML-KEM primitive and wraps that key to the browser using P-256 ECDH and AES-256-GCM. The browser then encrypts the credential payload with the delivered key.

This is a key-delivery demonstration, not a browser-side ML-KEM exchange, not a standards-compliant KEMTLS handshake, and not post-quantum end-to-end security. The browser path depends on classical P-256 and standard HTTPS. The backend separately uses the experimental native TCP pinned-key/Finished-MAC prototype. Keep ordinary HTTPS/TLS enabled.

`/kemtls/browser-encap` and `/kemtls/browser-encap-proxy` are retired and return an error; there is no browser-side liboqs-WASM encapsulation implementation in this repository.

---

## Tests

```bash
# Unit + integration tests
pytest tests/ -v

# Local ML-KEM/ML-DSA primitive/component demonstration (not a protocol test)
pytest tests/test_kemtls_protocol.py -v

# End-to-end OIDC flow (server must be running)
pytest tests/test_kemtls_oidc_e2e.py -v

# TCP server identity tests (requires liboqs)
pytest tests/test_kemtls_tcp_identity.py -v

# OIDC PKCE/client/redirect validation tests
pytest tests/test_oidc_security_helpers.py -v
```

---

## Benchmarks

Full methodology, raw numbers, and interpretation are in [BENCHMARKS.md](BENCHMARKS.md).

To reproduce:

```bash
python metrics/benchmark.py          # primitive and component-operation timings only
# Do not run the withdrawn legacy TLS-vs-KEMTLS comparison script.
```

---

## Deployment

The repository includes a Render Blueprint for an experimental demo. Set the required secrets in the Render dashboard before use. Render Free services have ephemeral filesystems and cannot attach persistent disks; therefore the default filesystem-backed identity keys can change on restart/redeploy. Do not use the Free plan for a deployment that depends on stable private-key identity. Use a paid persistent disk or an external managed key store before exposing the service to real users.

```yaml
services:
  - type: web
    name: quantumshield
    env: docker
    plan: free  # demo only; filesystem is ephemeral on the Free plan
    healthCheckPath: /
```

---

## References

1. P. Schwabe, D. Stebila, T. Wiggers — *Post-Quantum TLS without Handshake Signatures*, CCS 2021. [IACR ePrint 2020/534](https://eprint.iacr.org/2020/534)
2. F. Schardong et al. — *Post-Quantum OpenID Connect*, IEEE/ACM S&P 2023.
3. NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
4. NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)
5. Open Quantum Safe — [liboqs](https://github.com/open-quantum-safe/liboqs)
6. RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
7. RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3
