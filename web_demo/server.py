"""
QuantumShield Main Server (server.py)

This file acts as the primary web application and OIDC provider for the QuantumShield project.
It handles:
1. Serving the interactive Web Dashboard and comparison tools on port 9000.
2. Managing the Post-Quantum OIDC flow (Token endpoint, Authorize endpoint).
3. Starting `kemtls_server_tcp.py` in a background thread (port 9999) to provide
   a transparent, socket-level native KEMTLS transport for OIDC compliance.
4. Integrating the classical TLS simulation for baseline security comparison.

Usage: Run `python web_demo/server.py` to start the entire system.
"""

from flask import Flask, request, jsonify, render_template, redirect, session as flask_session
from flask_sock import Sock
import requests
import json
import time
import threading
import hashlib
import hmac
from datetime import datetime
import sys
import os
import base64
import ipaddress
import tempfile
import stat
from functools import wraps

# HKDF for KEM-derived key derivation (RFC 5869 / TLS 1.3 convention)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256 as _SHA256Cls
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM_IMPORT

# ECDH P-256 kept ONLY for the TLS comparison server (port 9443), NOT for KEMTLS
# (Note: This classical public-key import is isolated strictly for Baseline TLS comparison)
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, NoEncryption, PrivateFormat
)
from cryptography.hazmat.backends import default_backend

# Add parent directory to path to import dashboard modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# PQ crypto — REAL liboqs (required)
from web_demo.pq_crypto_real import RealKEMTLS as KEMTLSEngine, PQTokenService, KEM_ALG, SIG_ALG
from web_demo.oidc_security import (
    validate_authorization_request,
    validate_code_redemption,
    reserve_nonce_once,
)
_REAL_PQ_CRYPTO = True
print(f"[CRYPTO] Using REAL post-quantum cryptography: {KEM_ALG} + {SIG_ALG}")

try:
    from dashboard.state_updater import log_event, update_state
    from dashboard.pdf_exporter import export_pdf
except ImportError:
    # Fallback if dashboard modules don't exist
    def log_event(*args, **kwargs):
        pass
    def update_state(*args, **kwargs):
        pass
    def export_pdf(*args, **kwargs):
        pass

BASE = "http://localhost:8000"

def _load_or_create_flask_session_secret() -> str:
    """Load a stable Flask session secret from an env var or private file.

    In hosted deployment, prefer QUANTUMSHIELD_FLASK_SECRET_KEY set as a
    Render secret. For local development, a 0600 file is created under the
    user's home directory. Never store this file in the repository.
    """
    configured_secret = os.environ.get("QUANTUMSHIELD_FLASK_SECRET_KEY", "").strip()
    if configured_secret:
        if len(configured_secret.encode("utf-8")) < 32:
            raise RuntimeError("QUANTUMSHIELD_FLASK_SECRET_KEY must be at least 32 bytes")
        return configured_secret

    configured_path = os.environ.get("QUANTUMSHIELD_FLASK_SECRET_KEY_FILE", "").strip()
    key_path = os.path.abspath(os.path.expanduser(
        configured_path or os.path.join(os.path.expanduser("~"), ".quantumshield", "flask_session_secret.key")
    ))
    repo_root = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    real_key_path = os.path.realpath(key_path)
    try:
        inside_repository = os.path.commonpath([real_key_path, repo_root]) == repo_root
    except ValueError:  # Different Windows drives cannot share a common path.
        inside_repository = False
    if inside_repository:
        raise RuntimeError("Flask session secret must be stored outside the Git repository")
    os.makedirs(os.path.dirname(key_path), mode=0o700, exist_ok=True)

    if os.path.exists(key_path):
        if os.path.islink(key_path) or not os.path.isfile(key_path):
            raise RuntimeError("Flask session secret path must be a regular file")
        if os.name != "nt":
            os.chmod(key_path, 0o600)
        with open(key_path, "rb") as handle:
            secret = handle.read()
        if len(secret) < 32:
            raise RuntimeError("Flask session secret file is invalid or too short")
        return secret.hex()

    secret = os.urandom(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(key_path, flags, 0o600)
    except FileExistsError:
        with open(key_path, "rb") as handle:
            existing = handle.read()
        if len(existing) < 32:
            raise RuntimeError("Concurrent Flask session secret creation produced an invalid file")
        return existing.hex()
    with os.fdopen(fd, "wb") as handle:
        handle.write(secret)
        handle.flush()
        os.fsync(handle.fileno())
    if os.name != "nt":
        os.chmod(key_path, 0o600)
    return secret.hex()


app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 1_048_576
app.secret_key = _load_or_create_flask_session_secret()

# ── Secure Session Cookie Configuration ─────────────────────────────
# SESSION_COOKIE_SECURE = False in dev so Flask sets cookies over plain HTTP.
# In production (HTTPS), set this env var to '1' before starting the server.
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_SESSION_SECURE', '0') == '1'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
app.config['PERMANENT_SESSION_LIFETIME'] = 900  # 15 minutes

# Authenticate the local TCP-to-Flask bridge. This secret is never sent to
# browsers or remote clients; kemtls_server_tcp.py injects it only when
# forwarding a request to this Flask process. Configure the SAME value for
# the Flask process and TCP bridge through the deployment environment.
# Generate a value with: python -c "import secrets; print(secrets.token_hex(32))"
_INTERNAL_PROXY_TOKEN_ENV = "QUANTUMSHIELD_INTERNAL_PROXY_TOKEN"
_INTERNAL_PROXY_TOKEN = os.environ.get(_INTERNAL_PROXY_TOKEN_ENV, "").strip()
if len(_INTERNAL_PROXY_TOKEN) < 32:
    raise RuntimeError(
        "Set QUANTUMSHIELD_INTERNAL_PROXY_TOKEN to a strong secret of at least 32 characters"
    )

# ── Global error logging handler ─────────────────────────────────────
import traceback as _tb
from werkzeug.exceptions import HTTPException
@app.errorhandler(Exception)
def _log_exception(e):
    if isinstance(e, HTTPException):
        return e
    _tb.print_exc()
    from flask import jsonify as _jsonify
    app.logger.exception("Unhandled application exception")
    return _jsonify({'error': 'internal_server_error', 'message': 'An internal error occurred'}), 500

# ── Session Configuration ────────────────────────────────────────────
SESSION_TIMEOUT = 900  # 15 minutes of inactivity

sock = Sock(app)



# ── KEMTLS Key Derivation ───────────────────────────────────────────
def _hkdf_derive_key(shared_secret: bytes, salt: bytes = None, info: bytes = b"kemtls v1 channel key") -> bytes:
    """Derive AES-256 key from KEM shared secret using HKDF-SHA256."""
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.hashes import SHA256
    hkdf = HKDF(algorithm=SHA256(), length=32, salt=salt, info=info, backend=default_backend())
    return hkdf.derive(shared_secret)

# ── OIDC / KEMTLS state ──────────────────────────────────────
kemtls_engine = KEMTLSEngine()
token_service = PQTokenService(issuer="https://quantumshield.local")


def _load_or_create_handshake_signer():
    """Load or create the persistent ML-DSA HTTP-handshake identity key.

    The private key must be stored outside the repository on private persistent
    storage. File-backed identity is suitable for this single-worker prototype;
    production deployments should use a managed key store/HSM and an
    independently reviewed authentication protocol.
    """
    import oqs as _oqs

    default_key_file = os.path.join(
        os.path.expanduser("~"), ".quantumshield", "kemtls_handshake_mldsa_key.json"
    )
    configured_key_file = os.environ.get("QUANTUMSHIELD_HANDSHAKE_KEY_FILE", "").strip()
    key_file = os.path.abspath(
        os.path.expanduser(configured_key_file or default_key_file)
    )
    key_dir = os.path.dirname(key_file)
    repo_root = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    real_key_file = os.path.realpath(key_file)
    try:
        if os.path.commonpath([real_key_file, repo_root]) == repo_root:
            raise RuntimeError(
                "HTTP handshake private key must be stored outside the Git repository"
            )
    except ValueError:
        # Different Windows drives cannot share a common path.
        pass

    os.makedirs(key_dir, mode=0o700, exist_ok=True)
    if os.path.islink(key_file):
        raise RuntimeError("HTTP handshake key path must not be a symbolic link")

    def _load_key_file():
        if os.path.islink(key_file) or not os.path.isfile(key_file):
            raise RuntimeError("HTTP handshake key must be a regular non-symlink file")
        if os.path.getsize(key_file) > 1_000_000:
            raise RuntimeError("HTTP handshake key file is unexpectedly large")
        if os.name != "nt":
            os.chmod(key_file, 0o600)
            mode = stat.S_IMODE(os.stat(key_file).st_mode)
            if mode & 0o077:
                raise RuntimeError("HTTP handshake key file permissions must be 0600")
        try:
            with open(key_file, "r", encoding="utf-8") as handle:
                stored = json.load(handle)
            if not isinstance(stored, dict) or stored.get("algorithm") != SIG_ALG:
                raise ValueError("stored algorithm does not match configured SIG_ALG")
            secret_key = bytes.fromhex(stored["secret_key_hex"])
            public_key = bytes.fromhex(stored["public_key_hex"])
        except Exception as exc:
            raise RuntimeError(f"Stored HTTP handshake key file is invalid: {exc}") from exc
        if not secret_key or not public_key:
            raise RuntimeError("Stored HTTP handshake key is empty")

        signer = _oqs.Signature(SIG_ALG, secret_key=secret_key)
        challenge = b"QuantumShield HTTP handshake signing-key self-test v1"
        signature = signer.sign(challenge)
        verifier = _oqs.Signature(SIG_ALG)
        if not verifier.verify(challenge, signature, public_key):
            raise RuntimeError("Stored HTTP handshake ML-DSA key pair failed self-test")
        return signer, public_key

    if os.path.exists(key_file):
        return _load_key_file()

    signer = _oqs.Signature(SIG_ALG)
    public_key = signer.generate_keypair()
    secret_key = signer.export_secret_key()
    if not public_key or not secret_key:
        raise RuntimeError("liboqs did not generate a complete HTTP handshake signing key")
    stored = {
        "algorithm": SIG_ALG,
        "public_key_hex": public_key.hex(),
        "secret_key_hex": secret_key.hex(),
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = None
    try:
        fd = os.open(key_file, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(stored, handle)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        return _load_key_file()
    finally:
        if fd is not None:
            os.close(fd)
    if os.name != "nt":
        os.chmod(key_file, 0o600)
    return signer, public_key


# Dedicated persistent identity key for HTTP-handshake authentication.
# This is intentionally separate from the token-signing key in PQTokenService.
_handshake_signer, _handshake_sig_pk = _load_or_create_handshake_signer()
print(f"[KEMTLS] Persistent handshake signing key loaded ({SIG_ALG}).")
print(f"[KEMTLS] Provision this public key to trusted clients as ")
print(f"QUANTUMSHIELD_SERVER_SIG_PK_HEX={_handshake_sig_pk.hex()}")

# Thread safety: all shared dicts are protected by a single RLock.
# The RLock allows the same thread to re-acquire (re-entrant) if needed.
_state_lock = threading.RLock()

# TCP KEMTLS server singleton — prevents OSError: Address already in use on repeated calls
_tcp_server = None
_tcp_lock = threading.Lock()


def _get_tcp_server():
    """Return the module-level KEMTLSTCPServer singleton, starting it if needed."""
    global _tcp_server
    with _tcp_lock:
        if _tcp_server is None:
            import sys as _sys, os as _os
            _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
            from kemtls_server_tcp import KEMTLSTCPServer
            # Use 19999 to avoid collision when kemtls_server_tcp.py runs standalone on 9999
            _tcp_server = KEMTLSTCPServer(host='127.0.0.1', port=19999)
            threading.Thread(target=_tcp_server.run, daemon=True).start()
            time.sleep(0.4)  # Let server bind before first client connects
    return _tcp_server

oidc_auth_codes = {}   # code → {subject, nonce, created_at, kemtls_session}
oidc_tokens = {}       # access_token → {subject, scope, exp}

# Consumed nonces set (with expiry). Entries: nonce → expires_at timestamp.
# Prevents replay attacks: a nonce already in this set is rejected.
_used_nonces = {}      # nonce_str → expires_at (float, unix timestamp)
_NONCE_TTL = 600       # 10 minutes — matches auth code lifetime

OIDC_ISSUER = "https://quantumshield.local"

# Passwords are never hard-coded. Configure accounts using environment variables:
#   QUANTUMSHIELD_ADMIN_PASSWORD (required to enable the admin account)
#   QUANTUMSHIELD_ALICE_PASSWORD / QUANTUMSHIELD_BOB_PASSWORD (optional demo accounts)
# Every configured password must contain at least 12 characters. The old public
# demo passwords (quantum123, alice123, bob123) are deliberately not accepted.
def _hash_password(plaintext: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", plaintext.encode("utf-8"), salt, 100_000)
    return salt.hex() + ":" + dk.hex()


def _verify_password(plaintext: str, stored: str) -> bool:
    try:
        if not isinstance(plaintext, str) or not isinstance(stored, str):
            return False
        salt_hex, dk_hex = stored.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.pbkdf2_hmac("sha256", plaintext.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _build_configured_oidc_users() -> dict:
    account_specs = (
        ("admin", "QUANTUMSHIELD_ADMIN_PASSWORD", "Admin", "admin@quantumshield.local"),
        ("alice", "QUANTUMSHIELD_ALICE_PASSWORD", "Alice", "alice@quantumshield.local"),
        ("bob", "QUANTUMSHIELD_BOB_PASSWORD", "Bob", "bob@quantumshield.local"),
    )
    users = {}
    rejected_defaults = {"quantum123", "alice123", "bob123"}

    for username, env_name, display_name, email in account_specs:
        password = os.environ.get(env_name)
        if password is None or password == "":
            continue
        if len(password) < 12:
            raise RuntimeError(
                f"{env_name} must contain at least 12 characters; account {username!r} was not created"
            )
        if password.lower() in rejected_defaults:
            raise RuntimeError(f"{env_name} uses a known demo password and is not allowed")
        users[username] = {
            "password_hash": _hash_password(password),
            "name": display_name,
            "email": email,
        }

    return users


OIDC_USERS = _build_configured_oidc_users()
if not OIDC_USERS:
    print(
        "[AUTH] WARNING: no OIDC users are configured. Login is disabled until "
        "QUANTUMSHIELD_ADMIN_PASSWORD or another account password is set."
    )

# Registered OIDC clients (OIDC Core 1.0 §3.1.2.1 client registration).
# Maps client_id → set of allowed redirect_uris.
# Requests with unregistered client_ids are rejected with error:unauthorized_client.
OIDC_CLIENTS = {
    "quantumshield-dashboard": {
        "redirect_uris": {"http://localhost:9000/dashboard", "http://localhost:9000/callback", "https://c3i-hub.onrender.com/dashboard"},
        "client_name": "QuantumShield Dashboard",
    },
    "quantumshield-client": {
        "redirect_uris": set(),   # programmatic client — no redirect_uri constraint
        "client_name": "QuantumShield Python Adapter",
    },
    "tcp_test_client": {
        "redirect_uris": set(),
        "client_name": "TCP KEMTLS Test Client",
    },
    "browser_tcp_bridge": {
        "redirect_uris": set(),
        "client_name": "Browser TCP Bridge Client",
    },
}


_AUTH_CODE_TTL_SECONDS = 300


def _consume_validated_authorization_code(code, token_request):
    """Validate client, redirect URI, expiry and PKCE before consuming a code.

    The lock keeps validation and single-use removal atomic. A mismatched
    client/redirect/verifier does not consume the legitimate client's code.
    """
    if not isinstance(code, str) or not code or len(code) > 256:
        return None, "Invalid or expired authorization code"
    if not isinstance(token_request, dict):
        return None, "Invalid token request"

    with _state_lock:
        entry = oidc_auth_codes.get(code)
        if not isinstance(entry, dict):
            return None, "Invalid or expired authorization code"
        error = validate_code_redemption(
            entry,
            token_request,
            now=time.time(),
            lifetime_seconds=_AUTH_CODE_TTL_SECONDS,
        )
        if error:
            # Remove codes which are definitively expired, but do not let a
            # wrong client or wrong verifier consume another client's code.
            created_at = entry.get("created_at")
            if isinstance(created_at, (int, float)) and not isinstance(created_at, bool):
                age = time.time() - float(created_at)
                if age < 0 or age > _AUTH_CODE_TTL_SECONDS:
                    oidc_auth_codes.pop(code, None)
            return None, error
        return oidc_auth_codes.pop(code), None

# Store WebSocket clients
websocket_clients = []

# Test cases storage
test_cases = {}

# Performance metrics tracker
performance_metrics = {
    'total_handshakes': 0,
    'successful_handshakes': 0,
    'failed_handshakes': 0,
    'latencies': [],  # Store last 100 latencies
    'throughputs': [],  # Store last 100 throughput measurements
    'last_test_time': None,
    'start_time': time.time()
}

# Active sessions tracker
active_sessions = {}

# Initialize predefined test cases
def initialize_test_cases():
    """Initialize predefined test cases on server startup"""
    predefined_tests = [
        {
            'id': 'test-1',
            'type': 'protocol',
            'name': 'Basic ML-KEM Component Demonstration',
            'description': 'Runs local ML-KEM encapsulation/decapsulation and checks shared-secret equality; not a peer-to-peer protocol test.',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'symmetricCipher': 'AES-256-GCM',
                'failureMode': 'none'
            }
        },
        {
            'id': 'test-2',
            'type': 'security',
            'name': 'Local ML-DSA Signature Primitive',
            'description': 'Tests local ML-DSA-65 signing and verification; it does not authenticate a remote server identity.',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'failureMode': 'none'
            }
        },
        {
            'id': 'test-3',
            'type': 'performance',
            'name': 'Primitive Operation Performance',
            'description': 'Measures local cryptographic primitive and component-operation timings, not a complete protocol handshake.',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'iterations': 100,
                'failureMode': 'none'
            }
        },
        {
            'id': 'test-4',
            'type': 'failure',
            'name': 'Invalid Signature Test',
            'description': 'Tests server response to invalid signature',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'failureMode': 'invalid_signature'
            }
        },
        {
            'id': 'test-5',
            'type': 'failure',
            'name': 'Corrupt Ciphertext Test',
            'description': 'Tests handling of corrupted KEM ciphertext',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'failureMode': 'corrupt_ciphertext'
            }
        },
        {
            'id': 'test-6',
            'type': 'protocol',
            'name': 'OIDC over Experimental Encrypted Transport',
            'description': 'Tests the experimental encrypted OIDC transport flow; not a standards-compliant KEMTLS/TLS certification test.',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'failureMode': 'none'
            }
        },
        {
            'id': 'test-7',
            'type': 'protocol',
            'name': 'Local Two-KEM Component Demonstration',
            'description': 'Runs a local two-KEM demonstration; does not establish remote client identity.',
            'status': 'pending',
            'config': {
                'kemAlgorithm': 'ML-KEM-768',
                'signatureAlgorithm': 'ML-DSA-65',
                'failureMode': 'none',
                'mutualAuth': True
            }
        }
    ]
    
    for test in predefined_tests:
        test_cases[test['id']] = test
    
    print(f"[INIT] Initialized {len(test_cases)} test cases")

# Initialize test cases on startup
initialize_test_cases()

# System state for monitoring
system_state = {
    'server_status': 'online',
    'uptime': 0,
    'active_sessions': [],
    'total_handshakes': 0,
    'start_time': time.time(),
    'performance': {
        'handshakes_per_sec': 0,
        'avg_latency': 0,
        'throughput': 0
    },
    'resources': {
        'cpu': 0,
        'memory': 0,
        'network': 0
    }
}

# ── Authentication Helpers ──────────────────────────────────────────

def login_required(f):
    """
    Decorator that protects a route behind authentication.
    Checks session for 'authenticated' flag and enforces a 15-minute
    inactivity timeout. Refreshes last_activity on every authenticated request.
    Redirects unauthenticated or timed-out users to the login page.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if not flask_session.get("authenticated"):
            return redirect("/kemtls-login")
        # Session inactivity timeout check
        last_activity = flask_session.get("last_activity", 0)
        if time.time() - last_activity > SESSION_TIMEOUT:
            flask_session.clear()
            return redirect("/kemtls-login")
        # Refresh last_activity on every authenticated request
        flask_session["last_activity"] = time.time()
        return f(*args, **kwargs)
    return decorated


# Routes
@app.route("/")
def index():
    return render_template("landing.html")

@app.route("/kemtls-login")
def kemtls_login():
    return render_template("login.html")

@app.route("/tls-login")
def tls_login():
    return render_template("tls_login.html")

@app.route("/compare")
def compare():
    return render_template("comparison.html")

@app.route("/tls-dashboard")
def tls_dashboard_page():
    return render_template("tls_dashboard.html")

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/login")
def login_redirect():
    """Convenience alias → canonical login page."""
    return redirect("/kemtls-login")


@app.route("/logout")
def logout():
    """
    Logout endpoint — destroys the server-side session, removes all
    authentication data, and redirects to the login page.
    """
    flask_session.clear()
    return redirect("/kemtls-login")


@app.route("/export-pdf")
def export_pdf_route():
    export_pdf()
    return "", 200

# API Endpoints for Test Management
@app.route("/api/tests", methods=["GET"])
@login_required
def get_tests():
    print(f"[API] GET /api/tests - Returning {len(test_cases)} tests")
    tests_list = list(test_cases.values())
    return jsonify(tests_list)

@app.route("/api/tests/<test_id>", methods=["GET"])
@login_required
def get_test(test_id):
    if test_id not in test_cases:
        return jsonify({"error": "Test not found"}), 404
    return jsonify(test_cases[test_id])

@app.route("/api/tests", methods=["POST"])
@login_required
def create_test():
    """Create a new test case"""
    test_data = request.json
    print(f"[API] Creating new test: {test_data}")
    
    # Generate unique test ID
    test_id = f"test-{int(time.time() * 1000)}"
    test_data['id'] = test_id
    test_data['status'] = 'pending'
    test_data['createdAt'] = datetime.now().isoformat()
    
    # Ensure config exists
    if 'config' not in test_data:
        test_data['config'] = {}
    
    # Store in test_cases
    test_cases[test_id] = test_data
    print(f"[API] Test {test_id} created and stored. Total tests: {len(test_cases)}")
    
    # Broadcast to WebSocket clients
    broadcast_message({
        'type': 'test_created',
        'data': test_data
    })
    
    return jsonify(test_data), 201

@app.route("/api/tests/<test_id>/run", methods=["POST"])
@login_required
def run_test(test_id):
    print(f"[API] Running test: {test_id}")
    print(f"[API] Available tests: {list(test_cases.keys())}")
    
    if test_id not in test_cases:
        print(f"[API] ERROR: Test {test_id} not found!")
        return jsonify({"error": f"Test not found: {test_id}"}), 404
    
    test = test_cases[test_id]
    config = request.json or test.get('config', {})
    
    print(f"[API] Test config: {config}")
    
    # Update test status
    test['status'] = 'running'
    test['startedAt'] = datetime.now().isoformat()
    
    # Create active session entry
    session_id = f"sess_{test_id}_{int(time.time())}"
    active_sessions[session_id] = {
        'client': f"Test-{test_id}",
        'state': 'handshake',
        'algorithm': f"{config.get('kem', 'ML-KEM-768')}+{config.get('signature', 'ML-DSA-65')}",
        'messages': 0,
        'duration': 0,
        'status': 'connected',
        'start_time': time.time()
    }
    
    # Broadcast status update
    broadcast_message({
        'type': 'test_status_update',
        'data': {'testId': test_id, 'status': 'running'}
    })
    
    # Simulate test execution
    try:
        result = simulate_test_execution(test, config)
        
        # Update test with results
        test['status'] = 'passed' if result['success'] else 'failed'
        test['completedAt'] = datetime.now().isoformat()
        test['results'] = result
        
        # Remove from active sessions
        sessions_to_remove = [sid for sid, sess in active_sessions.items() if f"Test-{test_id}" in sess.get('client', '')]
        for sid in sessions_to_remove:
            del active_sessions[sid]
        
        # Broadcast completion
        broadcast_message({
            'type': 'test_status_update',
            'data': {'testId': test_id, 'status': test['status']}
        })
        
        print(f"[API] Test {test_id} completed: {test['status']}")
        return jsonify(result)
        
    except Exception as e:
        print(f"[API] ERROR executing test: {e}")
        import traceback
        traceback.print_exc()
        
        error_result = {
            'success': False,
            'message': f'Test execution error: {str(e)}',
            'error': {
                'code': 'EXECUTION_ERROR',
                'message': str(e)
            }
        }
        
        test['status'] = 'failed'
        test['results'] = error_result
        
        return jsonify(error_result), 500

@app.route("/api/system/state", methods=["GET"])
@login_required
def get_system_state():
    # Update uptime
    system_state['uptime'] = int(time.time() - system_state['start_time'])
    return jsonify(system_state)

@app.route("/api/system/metrics", methods=["GET"])
@login_required
def get_system_metrics():
    """Get real system performance metrics based on actual test execution"""
    
    # Calculate average latency from recent tests
    avg_latency = 0
    if performance_metrics['latencies']:
        avg_latency = sum(performance_metrics['latencies']) / len(performance_metrics['latencies'])
    
    # Calculate average throughput
    avg_throughput = 0
    if performance_metrics['throughputs']:
        avg_throughput = sum(performance_metrics['throughputs']) / len(performance_metrics['throughputs'])
    
    # Calculate handshakes per second (based on recent activity)
    handshakes_per_sec = 0
    if performance_metrics['last_test_time']:
        time_since_last = time.time() - performance_metrics['last_test_time']
        if time_since_last < 60:  # If test was in last minute
            # Estimate based on recent tests
            recent_tests = min(len(performance_metrics['latencies']), 10)
            if recent_tests > 0 and performance_metrics['latencies']:
                avg_test_duration = sum(performance_metrics['latencies'][-recent_tests:]) / recent_tests / 1000
                if avg_test_duration > 0:
                    handshakes_per_sec = 1 / avg_test_duration
    
    # Calculate uptime
    uptime = int(time.time() - performance_metrics['start_time'])
    
    return jsonify({
        'timestamp': datetime.now().isoformat(),
        'handshakes_per_sec': round(handshakes_per_sec, 2),
        'latency': round(avg_latency, 2),
        'throughput': round(avg_throughput, 2),
        'total_handshakes': performance_metrics['total_handshakes'],
        'successful_handshakes': performance_metrics['successful_handshakes'],
        'failed_handshakes': performance_metrics['failed_handshakes'],
        'uptime': uptime
    })

@app.route("/api/sessions", methods=["GET"])
@login_required
def get_sessions():
    """Get active KEMTLS sessions"""
    sessions_list = []
    for session_id, session in active_sessions.items():
        sessions_list.append({
            'id': session_id,
            'client': session.get('client', 'Unknown'),
            'state': session.get('state', 'active'),
            'algorithm': session.get('algorithm', 'ML-KEM-768+ML-DSA-65'),
            'messages': session.get('messages', 0),
            'duration': session.get('duration', 0),
            'status': session.get('status', 'connected')
        })
    return jsonify(sessions_list)

# WebSocket endpoint
@sock.route('/ws')
def websocket(ws):
    websocket_clients.append(ws)
    
    try:
        # Send initial connection message
        ws.send(json.dumps({
            'type': 'connected',
            'data': {'message': 'Connected to KEMTLS dashboard'}
        }))
        
        while True:
            # Keep connection alive and handle incoming messages
            data = ws.receive()
            if data:
                message = json.loads(data)
                handle_websocket_message(ws, message)
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        if ws in websocket_clients:
            websocket_clients.remove(ws)

def handle_websocket_message(ws, message):
    """Handle incoming WebSocket messages"""
    msg_type = message.get('type')
    
    if msg_type == 'subscribe_system':
        # Send current system state
        ws.send(json.dumps({
            'type': 'system_state_update',
            'data': system_state
        }))
    
    elif msg_type == 'subscribe_test':
        test_id = message.get('data', {}).get('testId')
        if test_id and test_id in test_cases:
            ws.send(json.dumps({
                'type': 'test_status_update',
                'data': test_cases[test_id]
            }))
    
    elif msg_type == 'ping':
        ws.send(json.dumps({'type': 'pong'}))

def broadcast_message(message):
    """Broadcast message to all connected WebSocket clients"""
    dead_clients = []
    for client in websocket_clients:
        try:
            client.send(json.dumps(message))
        except:
            dead_clients.append(client)
    
    # Remove dead clients
    for client in dead_clients:
        if client in websocket_clients:
            websocket_clients.remove(client)

def simulate_test_execution(test, config):
    """Execute KEMTLS test with REAL post-quantum cryptographic operations."""
    import oqs
    from web_demo.pq_crypto_real import KEM_ALG, SIG_ALG

    test_type = test.get('type', 'protocol')
    failure_mode = config.get('failureMode', 'none')

    # Track test start time
    test_start = time.time()
    timings = {}

    # Real KEMTLS handshake phases with actual crypto
    phases_info = [
        ('server_hello', 'Server generates KEM + signature keypairs'),
        ('client_kem_encap', 'Client performs REAL KEM encapsulation'),
        ('server_kem_decap', 'Server performs REAL KEM decapsulation'),
        ('server_auth', 'Server signs transcript with REAL ML-DSA-65'),
        ('client_verify', 'Client verifies signature with REAL ML-DSA-65'),
        ('channel_establishment', 'Secure channel established (AES-256-GCM)'),
    ]

    # ── Phase 1: Server keygen ──
    t0 = time.perf_counter()
    kem = oqs.KeyEncapsulation(KEM_ALG)
    kem_pk = kem.generate_keypair()
    sig = oqs.Signature(SIG_ALG)
    sig_pk = sig.generate_keypair()
    timings['keygen'] = (time.perf_counter() - t0) * 1000
    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'server_hello', 'type': 'log',
        'source': 'server', 'timestamp': datetime.now().isoformat(),
        'data': {'message': f'Generated {KEM_ALG} + {SIG_ALG} keypairs ({timings["keygen"]:.2f} ms)'}
    }})

    # ── Phase 2: Client KEM encapsulation ──
    t0 = time.perf_counter()
    client_kem = oqs.KeyEncapsulation(KEM_ALG)
    ciphertext, shared_secret_client = client_kem.encap_secret(kem_pk)
    timings['encap'] = (time.perf_counter() - t0) * 1000
    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'client_kem_encap', 'type': 'log',
        'source': 'client', 'timestamp': datetime.now().isoformat(),
        'data': {'message': f'KEM encapsulated: ct={len(ciphertext)}B, ss={len(shared_secret_client)}B ({timings["encap"]:.2f} ms)'}
    }})

    # ── Phase 3: Server KEM decapsulation ──
    t0 = time.perf_counter()
    if failure_mode == 'corrupt_ciphertext':
        corrupted_ct = bytearray(ciphertext)
        corrupted_ct[0] ^= 0xFF
        shared_secret_server = kem.decap_secret(bytes(corrupted_ct))
    else:
        shared_secret_server = kem.decap_secret(ciphertext)
    timings['decap'] = (time.perf_counter() - t0) * 1000
    secrets_match = (shared_secret_client == shared_secret_server)
    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'server_kem_decap', 'type': 'log',
        'source': 'server', 'timestamp': datetime.now().isoformat(),
        'data': {'message': f'KEM decapsulated: match={secrets_match} ({timings["decap"]:.2f} ms)'}
    }})

    # ── Phase 4: Server signs transcript ──
    import hashlib
    transcript = kem_pk + sig_pk + ciphertext
    transcript_hash = hashlib.sha3_256(transcript).digest()
    t0 = time.perf_counter()
    signature = sig.sign(transcript_hash)
    timings['sign'] = (time.perf_counter() - t0) * 1000

    if failure_mode == 'invalid_signature':
        signature = bytearray(signature)
        signature[0] ^= 0xFF
        signature = bytes(signature)

    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'server_auth', 'type': 'log',
        'source': 'server', 'timestamp': datetime.now().isoformat(),
        'data': {'message': f'Signed transcript: sig={len(signature)}B ({timings["sign"]:.2f} ms)'}
    }})

    # ── Phase 5: Client verifies signature ──
    t0 = time.perf_counter()
    verifier = oqs.Signature(SIG_ALG)
    try:
        sig_valid = verifier.verify(transcript_hash, signature, sig_pk)
    except Exception:
        sig_valid = False
    timings['verify'] = (time.perf_counter() - t0) * 1000
    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'client_verify', 'type': 'log',
        'source': 'client', 'timestamp': datetime.now().isoformat(),
        'data': {'message': f'Signature valid={sig_valid} ({timings["verify"]:.2f} ms)'}
    }})

    # ── Phase 6: Channel established ──
    broadcast_message({'type': 'test_event', 'data': {
        'testId': test['id'], 'phase': 'channel_establishment', 'type': 'log',
        'source': 'server', 'timestamp': datetime.now().isoformat(),
        'data': {'message': 'AES-256-GCM channel established from shared secret'}
    }})

    # Log entries
    for phase, desc in phases_info:
        broadcast_message({'type': 'log', 'data': {
            'timestamp': datetime.now().isoformat(), 'level': 'info',
            'source': 'test', 'message': f'[{phase}] {desc}'
        }})

    # Duration and results
    test_duration = (time.time() - test_start) * 1000

    # Success logic
    if test_type == 'failure':
        if failure_mode == 'invalid_signature':
            success = not sig_valid  # Correctly detected bad sig
        elif failure_mode == 'corrupt_ciphertext':
            success = not secrets_match  # Correctly detected mismatch
        else:
            success = False
    else:
        success = secrets_match and sig_valid

    bytes_exchanged = len(kem_pk) + len(sig_pk) + len(ciphertext) + len(signature)
    throughput_kbps = (bytes_exchanged / max(test_duration / 1000, 0.001)) / 1024

    result = {
        'success': success,
        'message': 'Test completed successfully' if success else 'Test failed',
        'real_crypto': True,
        'algorithms': {'kem': KEM_ALG, 'sig': SIG_ALG},
        'handshake': {
            'totalDuration': round(test_duration, 3),
            'messageCount': 6,
            'bytesExchanged': bytes_exchanged,
        },
        'performance': {
            'kemKeygenTime': round(timings.get('keygen', 0), 3),
            'kemEncapTime': round(timings.get('encap', 0), 3),
            'kemDecapTime': round(timings.get('decap', 0), 3),
            'signTime': round(timings.get('sign', 0), 3),
            'verifyTime': round(timings.get('verify', 0), 3),
            'latency': round(test_duration, 3),
            'throughput': round(throughput_kbps, 2),
        },
        'security': {
            'signatureVerified': sig_valid,
            'sharedSecretMatch': secrets_match,
            'encryptionIntegrity': secrets_match and sig_valid,
        },
    }

    # Update global performance metrics
    performance_metrics['total_handshakes'] += 1
    if success:
        performance_metrics['successful_handshakes'] += 1
    else:
        performance_metrics['failed_handshakes'] += 1

    performance_metrics['latencies'].append(test_duration)
    if len(performance_metrics['latencies']) > 100:
        performance_metrics['latencies'].pop(0)

    performance_metrics['throughputs'].append(throughput_kbps)
    if len(performance_metrics['throughputs']) > 100:
        performance_metrics['throughputs'].pop(0)

    performance_metrics['last_test_time'] = time.time()

    if not success and test_type != 'failure':
        result['error'] = {
            'code': 'CRYPTO_FAILURE',
            'message': f'Cryptographic operation failed: sig_valid={sig_valid}, secrets_match={secrets_match}',
            'phase': 'client_verify' if not sig_valid else 'server_kem_decap',
        }

    return result

# Background thread to send periodic updates (REAL metrics, no random)
def send_periodic_updates():
    try:
        import psutil
        _has_psutil = True
    except ImportError:
        _has_psutil = False

    while True:
        time.sleep(2)

        # Update uptime
        system_state['uptime'] = int(time.time() - system_state['start_time'])

        # Real handshake metrics from performance_metrics
        if performance_metrics['latencies']:
            avg_lat = sum(performance_metrics['latencies']) / len(performance_metrics['latencies'])
        else:
            avg_lat = 0.0

        if performance_metrics['throughputs']:
            avg_tp = sum(performance_metrics['throughputs']) / len(performance_metrics['throughputs'])
        else:
            avg_tp = 0.0

        hs_per_sec = 0.0
        if performance_metrics['last_test_time']:
            elapsed = time.time() - performance_metrics['last_test_time']
            if elapsed < 60 and performance_metrics['latencies']:
                recent = performance_metrics['latencies'][-10:]
                avg_dur = sum(recent) / len(recent) / 1000
                if avg_dur > 0:
                    hs_per_sec = 1 / avg_dur

        system_state['performance']['handshakes_per_sec'] = round(hs_per_sec, 2)
        system_state['performance']['avg_latency'] = round(avg_lat, 2)
        system_state['performance']['throughput'] = round(avg_tp, 2)

        # Real CPU/memory via psutil (graceful fallback to 0)
        if _has_psutil:
            system_state['resources']['cpu'] = psutil.cpu_percent(interval=None)
            system_state['resources']['memory'] = psutil.virtual_memory().percent

        # Broadcast to connected clients
        broadcast_message({
            'type': 'system_state_update',
            'data': system_state
        })

# Start background thread
update_thread = threading.Thread(target=send_periodic_updates, daemon=True)
update_thread.start()


def _cleanup_expired_state():
    """Background thread: proactively prune expired KEMTLS sessions,
    auth codes and nonces so dicts don't grow without bound.
    Runs every 60 seconds. All mutations are under _state_lock."""
    while True:
        time.sleep(60)
        now = time.time()
        with _state_lock:
            for k in [k for k, v in list(kemtls_sessions.items())
                      if now - v["created_at"] > 600]:
                kemtls_sessions.pop(k, None)
            for k in [k for k, v in list(oidc_auth_codes.items())
                      if now - v["created_at"] > 300]:
                oidc_auth_codes.pop(k, None)
            for k in [k for k, exp in list(_used_nonces.items()) if now > exp]:
                _used_nonces.pop(k, None)
            for k in [k for k, v in list(oidc_tokens.items())
                      if now > v.get("exp", 0)]:
                oidc_tokens.pop(k, None)


_cleanup_thread = threading.Thread(target=_cleanup_expired_state, daemon=True)
_cleanup_thread.start()




# ═══════════════════════════════════════════════════════════════════════
#  OIDC + KEMTLS Endpoints
# ═══════════════════════════════════════════════════════════════════════

def _require_kemtls_channel():
    """Require a request forwarded by the trusted local TCP bridge.

    X-KEMTLS-Session by itself is user-controlled and is NOT authentication.
    The TCP bridge must also inject the private proxy token over the loopback
    connection. The token is compared in constant time and is never returned.
    """
    marker = request.headers.get("X-KEMTLS-Session", "")
    supplied_token = request.headers.get("X-KEMTLS-Proxy-Token", "")

    if (
        request.remote_addr not in {"127.0.0.1", "::1"}
        or marker != "true"
        or not supplied_token
        or not hmac.compare_digest(supplied_token, _INTERNAL_PROXY_TOKEN)
    ):
        return jsonify({
            "error": "invalid_request",
            "error_description": "Request must arrive through the authenticated KEMTLS proxy",
        }), 403

    return None

@app.route("/.well-known/openid-configuration", methods=["GET"])
def oidc_discovery():
    """OIDC-style discovery document for this experimental prototype.

    Returns the discovery document as plain JSON with Content-Type:
    application/json, as required by OIDC Discovery 1.0. The ML-DSA-65
    JWS signature is included as a detached signature in the
    X-JWS-Signature response header so compliant relying parties can
    parse the top-level fields directly without unwrapping a JWS envelope.
    """
    base = request.url_root.rstrip("/")
    discovery_doc = {
        "issuer": OIDC_ISSUER,
        "authorization_endpoint": f"{base}/oidc/authorize",
        "token_endpoint": f"{base}/oidc/token",
        "userinfo_endpoint": f"{base}/oidc/userinfo",
        "jwks_uri": f"{base}/oidc/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [SIG_ALG],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["none"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "transport_security": "Experimental encrypted channel; standard HTTPS/TLS remains required",
        "kem_algorithms_supported": [KEM_ALG],
        "signature_algorithms_supported": [SIG_ALG],
        "nist_security_level": 3,
    }
    # Compute detached JWS signature for integrity — returned in header only.
    # Body remains plain JSON so OIDC relying parties can parse it directly.
    jws = token_service.sign_document(discovery_doc)
    response = app.response_class(
        response=json.dumps(discovery_doc),
        status=200,
        mimetype="application/json",
    )
    # Detached signature header: relying parties that want to verify integrity
    # can check this header against the body.
    response.headers["X-JWS-Signature"] = jws.get("signature", "")
    response.headers["X-JWS-Protected"] = jws.get("protected", "")
    return response


@app.route("/oidc/jwks", methods=["GET"])
def oidc_jwks():
    """PQ public keys for token verification — JWS-signed with ML-DSA-65."""
    jwks = token_service.get_jwks()
    jws = token_service.sign_document(jwks)
    return app.response_class(
        response=json.dumps(jws),
        status=200,
        mimetype="application/jose+json",
    )


@app.route("/oidc/authorize", methods=["POST"])
def oidc_authorize():
    """
    OIDC Authorization endpoint — performs:
      1. KEMTLS handshake (transport layer)
      2. User authentication
      3. Authorization code issuance
    """
    # Enforce KEMTLS-only access
    guard = _require_kemtls_channel()
    if guard:
        return guard

    flow_start = time.time()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request", "error_description": "A JSON object is required"}), 400
    username = data.get("username", "")
    password = data.get("password", "")

    # OIDC Core 1.0 required parameters
    response_type = data.get("response_type", "code")
    state = data.get("state", "")
    redirect_uri = data.get("redirect_uri", "")
    client_id = data.get("client_id", "quantumshield-dashboard")
    nonce = data.get("nonce", os.urandom(16).hex())
    code_challenge = data.get("code_challenge", "")
    code_challenge_method = data.get("code_challenge_method", "S256")

    if response_type != "code":
        return jsonify({"error": "unsupported_response_type",
                        "message": "Only response_type=code is supported"}), 400

    # Bind the authorization request to a registered public client, its exact
    # redirect URI, and mandatory PKCE S256. All registered clients are public.
    validation_error = validate_authorization_request(
        OIDC_CLIENTS, client_id, redirect_uri,
        code_challenge, code_challenge_method,
    )
    if validation_error:
        return jsonify({
            "error": "invalid_request",
            "error_description": validation_error,
        }), 400
    if not isinstance(nonce, str) or len(nonce) < 16 or len(nonce) > 256:
        return jsonify({"error": "invalid_request", "error_description": "A nonce of 16-256 characters is required"}), 400
    if not isinstance(state, str) or len(state) > 256:
        return jsonify({"error": "invalid_request", "error_description": "state must be a string of at most 256 characters"}), 400

    # The route is reachable only through the authenticated local TCP proxy.
    # The proxy completes its pinned-key handshake before forwarding this request.
    # Do not run RealKEMTLS.perform_handshake() here: it is a single-process
    # component demonstration, not a transport authentication check.
    log_event(
        "Transport",
        "Request received through authenticated internal TCP proxy",
        "PASS",
        "INFO",
    )

    # Authenticate user (salted PBKDF2-HMAC-SHA256, constant-time comparison).
    user = OIDC_USERS.get(username)
    if not user or not _verify_password(password, user["password_hash"]):
        log_event("Authentication", f"Login failed for user '{username}'", "FAIL", "HIGH")
        return jsonify({
            "success": False,
            "message": "Invalid username or password",
        }), 401

    log_event("Authentication", f"User '{username}' authenticated", "PASS", "INFO")

    # — Step 3: Issue authorization code ————————————————
    auth_code = os.urandom(32).hex()
    auth_time = time.time()
    with _state_lock:
        if not reserve_nonce_once(
            _used_nonces, nonce, now=auth_time, lifetime_seconds=_NONCE_TTL
        ):
            return jsonify({"error": "invalid_request", "error_description": "nonce has already been used"}), 400
        oidc_auth_codes[auth_code] = {
            "subject": username,
            "nonce": nonce,
            "created_at": auth_time,
            "kemtls_session": True,
            "state": state,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        }

    auth_duration = (time.time() - flow_start) * 1000
    log_event("Authorization", f"Authorization code issued for '{username}'", "PASS", "INFO")

    response_data = {
        "success": True,
        "message": "Authorization successful over the authenticated experimental TCP proxy",
        "authorization": {
            "code": auth_code,
            "duration_ms": round(auth_duration, 2),
            "grant_type": "authorization_code",
            "scope": "openid profile email",
        },
    }
    if state:
        response_data["authorization"]["state"] = state

    return jsonify(response_data)


@app.route("/oidc/token", methods=["POST"])
def oidc_token():
    """
    OIDC Token endpoint — exchanges authorization code for tokens.
    Returns ID Token + Access Token, both signed with ML-DSA-65 (FIPS 204).
    """
    # Enforce KEMTLS-only access
    guard = _require_kemtls_channel()
    if guard:
        return guard

    flow_start = time.time()   # track real total round-trip from token request start
    token_start = flow_start
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request", "error_description": "A JSON object is required"}), 400
    code = data.get("code", "")
    grant_type = data.get("grant_type", "")

    if grant_type != "authorization_code":
        return jsonify({"error": "unsupported_grant_type"}), 400

    auth_entry, redemption_error = _consume_validated_authorization_code(code, data)
    if redemption_error:
        return jsonify({"error": "invalid_grant", "error_description": redemption_error}), 400

    subject = auth_entry["subject"]
    nonce = auth_entry.get("nonce", "")

    session_id_or_bool = auth_entry.get("kemtls_session", "")
    if session_id_or_bool is True:
        session_hash = hashlib.sha256(b"web_session").hexdigest()
    elif session_id_or_bool:
        session_hash = hashlib.sha256(str(session_id_or_bool).encode()).hexdigest()
    else:
        session_hash = None

    # Issue Access Token first so we can compute at_hash for the ID Token
    access_token_data = token_service.create_access_token(subject=subject, session_hash=session_hash)
    access_token_str = access_token_data["token"]

    # at_hash: base64url(left-half of SHA3-256(access_token))
    at_hash_bytes = hashlib.sha3_256(access_token_str.encode()).digest()[:16]
    at_hash = base64.urlsafe_b64encode(at_hash_bytes).rstrip(b"=").decode()

    # Issue ID Token (ML-DSA-65 signed JWT) with at_hash
    id_token_data = token_service.create_id_token(
        subject=subject,
        audience=auth_entry["client_id"],
        nonce=nonce,
        at_hash=at_hash,
        session_hash=session_hash,
    )

    # Store access token for validation under lock
    with _state_lock:
        oidc_tokens[access_token_str] = {
            "subject": subject,
            "scope": "openid profile email",
            "exp": access_token_data["payload"]["exp"],
        }

    # Session fixation prevention — regenerate session ID after successful login
    _session_data = {
        "user": subject,
        "username": subject,
        "authenticated": True,
        "login_time": time.time(),
        "last_activity": time.time(),
    }
    flask_session.clear()
    flask_session.update(_session_data)
    flask_session.permanent = True
    flask_session.modified = True

    token_duration = (time.time() - token_start) * 1000
    total_flow = round((time.time() - flow_start) * 1000, 2)  # real measured total

    log_event("Token", f"ID Token + Access Token issued for '{subject}' (ML-DSA-65)", "PASS", "INFO")

    return jsonify({
        "id_token": id_token_data["token"],
        "access_token": access_token_str,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "openid profile email",
        "id_token_info": {
            "header": id_token_data["header"],
            "payload": id_token_data["payload"],
            "signature_algorithm": id_token_data["signature_algorithm"],
            "signature_size": id_token_data["signature_size"],
            "signature_preview": id_token_data["signature_preview"],
            "alg_note": id_token_data.get("alg_note"),
        },
        "duration_ms": round(token_duration, 2),
        "total_flow_ms": total_flow,
    })


@app.route("/oidc/userinfo", methods=["GET"])
def oidc_userinfo():
    """Prototype UserInfo endpoint; requires a server-issued valid access token."""
    # Enforce KEMTLS-only access
    guard = _require_kemtls_channel()
    if guard:
        return guard

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid_token"}), 401

    token = auth_header[7:]
    verified_claims = token_service.verify_access_token(token)
    if not isinstance(verified_claims, dict) or verified_claims.get("valid") is not True:
        return jsonify({"error": "invalid_token"}), 401

    # The ML-DSA signature and exp/iss/sub/scope/jti claims are authoritative.
    # Do not require an in-memory token registry: a valid token should remain
    # verifiable across an application restart when the persistent signing key
    # is unchanged.
    username = verified_claims["sub"]
    user = OIDC_USERS.get(username, {})

    return jsonify({
        "sub": username,
        "name": user.get("name", username),
        "email": user.get("email", ""),
        "email_verified": True,
    })


@app.route("/oidc/logout", methods=["POST"])
def oidc_logout():
    """Logout — clear session."""
    flask_session.clear()
    log_event("Authentication", "User logged out", "PASS", "INFO")
    return jsonify({"success": True, "message": "Logged out"})


# ═══════════════════════════════════════════════════════════════════════
#  KEMTLS Encrypted Channel — Transport-Layer Security for OIDC
#  All OIDC request/response payloads travel encrypted with
#  the KEM-derived AES-256-GCM key, replacing TLS record-layer.
# ═══════════════════════════════════════════════════════════════════════

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# KEMTLS session store: session_id → {channel, created_at}
# Protected by _state_lock for thread safety.
kemtls_sessions = {}


class SecureOIDCChannel:
    """
    AES-256-GCM record-layer channel keyed from KEMTLS shared secret.

    Replaces the TLS record layer for OIDC communication:
      - ML-KEM-768 replaces ECDH for key agreement (post-quantum)
      - ML-DSA-65 replaces ECDSA for server authentication (post-quantum)
      - AES-256-GCM provides symmetric channel encryption
      - No X.509 certificates — PQ public keys are used directly
      - Key derived via HKDF-SHA256 (RFC 5869), not raw SHA-256

    All OIDC request/response payloads are encrypted with AES-256-GCM
    using a key derived from the ML-KEM-768 shared secret via HKDF.
    """

    def __init__(self, shared_secret: bytes, salt: bytes = None):
        # HKDF-SHA256 key derivation per RFC 5869 / KEMTLS recommendation.
        self.key = _hkdf_derive_key(shared_secret, salt=salt)
        self.aes = AESGCM(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.aes.encrypt(nonce, plaintext, None)

    def decrypt(self, data: bytes) -> bytes:
        return self.aes.decrypt(data[:12], data[12:], None)





@app.route("/kemtls/handshake", methods=["POST"])
def kemtls_handshake_endpoint():
    """Create an experimental ML-KEM channel authenticated by ML-DSA.

    The client must independently pin/provision the public key printed at
    server startup via QUANTUMSHIELD_SERVER_SIG_PK_HEX. The key in this response
    is included for comparison only; it is not itself a trust anchor.
    """
    import oqs as _oqs

    req_data = request.get_json(silent=True) or {}

    # Reject any legacy classical ECDH path explicitly.
    if req_data.get("client_ecdh_pk"):
        return jsonify({
            "success": False,
            "error": "classical_path_removed",
            "message": (
                "The classical ECDH path is disabled. Send client_kem_pk "
                "(ML-KEM public-key hex) to use the post-quantum path."
            ),
        }), 400

    client_kem_pk_hex = req_data.get("client_kem_pk")
    if not isinstance(client_kem_pk_hex, str) or not client_kem_pk_hex.strip():
        return jsonify({
            "success": False,
            "error": "missing_client_kem_pk",
            "message": "client_kem_pk (ML-KEM public-key hex) is required.",
        }), 400

    try:
        client_pk = bytes.fromhex(client_kem_pk_hex)
    except ValueError:
        return jsonify({
            "success": False,
            "error": "invalid_client_kem_pk",
            "message": "client_kem_pk must be valid hexadecimal data.",
        }), 400

    if not client_pk:
        return jsonify({
            "success": False,
            "error": "invalid_client_kem_pk",
            "message": "client_kem_pk cannot be empty.",
        }), 400

    try:
        # Encapsulate to the client's per-session ML-KEM public key.
        kem_encapsulator = _oqs.KeyEncapsulation(KEM_ALG)
        kem_ciphertext, kem_shared_secret = kem_encapsulator.encap_secret(client_pk)

        # This salt and info string must exactly match the client adapter.
        channel_key = _hkdf_derive_key(
            kem_shared_secret,
            salt=kem_ciphertext[:32],
            info=b"kemtls v1 channel key",
        )

        # Bind the client KEM key, stable server identity key, and ciphertext.
        transcript_hash = hashlib.sha3_256(
            client_pk + _handshake_sig_pk + kem_ciphertext
        ).digest()
        signature = _handshake_signer.sign(transcript_hash)

        channel = SecureOIDCChannel.__new__(SecureOIDCChannel)
        channel.key = channel_key
        channel.aes = AESGCM(channel_key)

        session_id = os.urandom(16).hex()
        with _state_lock:
            kemtls_sessions[session_id] = {
                "channel": channel,
                "created_at": time.time(),
            }

    except Exception as exc:
        import traceback
        traceback.print_exc()
        return jsonify({
            "success": False,
            "error": "handshake_crypto_failure",
            "message": "The cryptographic handshake could not be completed.",
        }), 500

    log_event(
        "Transport",
        "ML-KEM channel created and authenticated with persistent ML-DSA key",
        "PASS",
        "INFO",
    )

    return jsonify({
        "success": True,
        "session_id": session_id,
        "kem_ciphertext": kem_ciphertext.hex(),
        "sig_pk_hex": _handshake_sig_pk.hex(),
        "signature_hex": signature.hex(),
        "signature_algorithm": SIG_ALG,
        "kem_algorithm": KEM_ALG,
        "channel_kdf": "HKDF-SHA256",
        "channel_salt_hex": kem_ciphertext[:32].hex(),
        "server_authentication": "ML-DSA signature verified against an independently provisioned client key pin",
        "experimental": True,
        "finished_mac_implemented": False,
        "kemtls": {
            "protocol": "Experimental ML-KEM-768 + ML-DSA-65 authenticated channel",
            "real_crypto": True,
            "finished_mac_implemented": False,
        },
    })


@app.route("/kemtls/send", methods=["POST"])
def kemtls_send():
    """
    KEMTLS Encrypted Channel — Send/Receive OIDC data.

    Receives AES-256-GCM encrypted OIDC request (encrypted by client
    using the KEM-derived key), decrypts it, processes the OIDC operation,
    encrypts the response, and returns it.

    This replaces TLS record-layer encryption: ALL OIDC payloads
    travel encrypted with the KEMTLS-derived key.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request", "message": "A JSON object is required"}), 400
    session_id = data.get("session_id", "")
    encrypted_hex = data.get("encrypted_data", "")
    if (
        not isinstance(session_id, str) or not session_id or len(session_id) > 128
        or not isinstance(encrypted_hex, str) or not encrypted_hex
        or len(encrypted_hex) > 2 * 131072
    ):
        return jsonify({"error": "invalid_request", "message": "Invalid or oversized encrypted channel request"}), 400

    # Thread-safe session validation and expiry check under lock.
    with _state_lock:
        session = kemtls_sessions.get(session_id)
        if not session:
            return jsonify({"error": "Invalid or expired KEMTLS session"}), 401
        if time.time() - session["created_at"] > 600:
            kemtls_sessions.pop(session_id, None)
            return jsonify({"error": "KEMTLS session expired"}), 401
        # Copy channel reference (channel itself is immutable after creation)
        channel = session["channel"]

    try:
        # Decrypt request using KEM-derived AES-256-GCM key
        encrypted_bytes = bytes.fromhex(encrypted_hex)
        plaintext = channel.decrypt(encrypted_bytes)
        oidc_request = json.loads(plaintext.decode())
    except Exception as e:
        log_event("Transport", f"KEMTLS channel decryption failed: {e}", "FAIL", "HIGH")
        return jsonify({"error": "Decryption failed — invalid KEMTLS channel data"}), 400

    # Route OIDC request through encrypted channel
    # Set Flask g flag so _require_kemtls_channel() knows this request
    # arrived via the real encrypted path (not raw HTTP with a header).
    import flask
    flask.g._kemtls_verified_session = True
    with _state_lock:
        if session_id in kemtls_sessions:
            kemtls_sessions[session_id]["channel_verified"] = True

    oidc_response = _handle_kemtls_oidc(oidc_request, session_id)

    # Encrypt response using KEM-derived AES-256-GCM key
    response_json = json.dumps(oidc_response).encode()
    encrypted_response = channel.encrypt(response_json)

    return jsonify({
        "encrypted_data": encrypted_response.hex()
    })


@app.route("/kemtls/browser-encap", methods=["POST"])
def kemtls_browser_encap():
    """Retired endpoint: the current browser client does not perform ML-KEM encapsulation."""
    return jsonify({
        "success": False,
        "error": "browser_kem_encapsulation_not_supported",
        "message": (
            "The current browser client uses a P-256-wrapped demonstration key. "
            "This endpoint is disabled until a real browser-side ML-KEM client is available."
        ),
    }), 410


@app.route("/kemtls/browser-handshake", methods=["POST"])
def kemtls_browser_handshake():
    """
    Hybrid KEMTLS browser handshake (Round 1 + Proxy Key Delivery).
    
    Experimental browser key-delivery demonstration.

    The server generates an ML-KEM-derived demonstration key and wraps it to
    the browser using classical P-256 ECDH. This browser path is therefore not
    post-quantum end-to-end and is not a standards-compliant KEMTLS handshake.
    Keep HTTPS enabled. The native TCP prototype is a separate pinned-key
    experiment and is not independently reviewed or a TLS replacement.
    """
    import oqs as _oqs

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "invalid_request"}), 400
    client_p256_pk_hex = data.get("client_p256_pk")
    if not isinstance(client_p256_pk_hex, str) or len(client_p256_pk_hex) != 130:
        return jsonify({"success": False, "error": "invalid_p256_public_key"}), 400

    try:
        client_p256_pk_bytes = bytes.fromhex(client_p256_pk_hex)
        if len(client_p256_pk_bytes) != 65 or client_p256_pk_bytes[0] != 0x04:
            raise ValueError("Expected a 65-byte uncompressed P-256 public key")
        client_p256_pk_obj = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), client_p256_pk_bytes
        )

        # This is a server-generated demonstration secret using an ML-KEM
        # primitive. It is NOT a browser-side ML-KEM exchange: the server
        # generates the secret and wraps it to the browser with P-256 ECDH.
        kem = _oqs.KeyEncapsulation(KEM_ALG)
        try:
            server_kem_pk = kem.generate_keypair()
            kem_ciphertext, demo_shared_secret = kem.encap_secret(server_kem_pk)
        finally:
            kem.free()

        demo_session_key = _hkdf_derive_key(
            demo_shared_secret,
            salt=kem_ciphertext[:32],
            info=b"quantumshield browser key-delivery demo v1",
        )

        # P-256 ECDH wraps the server-generated demonstration key. External
        # access MUST remain behind HTTPS; this is not post-quantum browser TLS.
        server_p256_sk = ec.generate_private_key(ec.SECP256R1())
        server_p256_pk = server_p256_sk.public_key()
        ecdh_secret = server_p256_sk.exchange(ec.ECDH(), client_p256_pk_obj)
        wrapping_key = HKDF(
            algorithm=_SHA256Cls(), length=32, salt=None,
            info=b"quantumshield browser p256 key wrapper v1",
            backend=default_backend(),
        ).derive(ecdh_secret)
        wrap_aes = _AESGCM_IMPORT(wrapping_key)
        nonce = os.urandom(12)
        wrapped_demo_key = nonce + wrap_aes.encrypt(nonce, demo_session_key, None)

        session_id = os.urandom(16).hex()
        channel = SecureOIDCChannel.__new__(SecureOIDCChannel)
        channel.key = demo_session_key
        channel.aes = _AESGCM_IMPORT(demo_session_key)
        with _state_lock:
            kemtls_sessions[session_id] = {
                "channel": channel,
                "created_at": time.time(),
            }

        log_event(
            "Transport",
            "Experimental browser key-delivery demo: P-256 ECDH wrapper; not post-quantum browser handshake",
            "INFO",
            "INFO",
        )
        return jsonify({
            "success": True,
            "session_id": session_id,
            "server_p256_pk": server_p256_pk.public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint
            ).hex(),
            "wrapped_pq_key": wrapped_demo_key.hex(),
            "browser_transport": "P-256 ECDH key delivery; HTTPS required; not a post-quantum browser handshake",
        })

    except (ValueError, TypeError) as exc:
        log_event("Transport", "Browser key-delivery request rejected", "FAIL", "HIGH")
        return jsonify({"success": False, "error": "invalid_p256_public_key"}), 400
    except Exception:
        app.logger.exception("Browser key-delivery demonstration failed")
        log_event("Transport", "Browser key-delivery demonstration failed", "FAIL", "HIGH")
        return jsonify({"success": False, "error": "browser_key_delivery_failed"}), 500



@app.route("/kemtls/browser-encap-proxy", methods=["POST"])
def kemtls_browser_encap_proxy():
    """
    DISABLED: Server-proxy encapsulation is cryptographically invalid.

    A genuine KEMTLS key exchange requires the CLIENT to encapsulate against
    the server's KEM public key. When the server performs both sides (encap
    and decap), no real key agreement occurs — the 'shared secret' was never
    secret from the encapsulating party.

    Browser-side ML-KEM is not implemented in this repository. The supported
    browser demonstration uses a server-generated key wrapped by P-256 ECDH.
    This endpoint remains disabled until a genuine browser-side ML-KEM client
    and a reviewed message flow are implemented.
    """
    return jsonify({
        "error": "disabled",
        "reason": (
            "Browser-side ML-KEM encapsulation is not implemented. The current "
            "browser flow is a P-256 ECDH key-delivery demonstration and must "
            "not be described as a post-quantum browser handshake."
        ),
    }), 410


@app.route("/kemtls/redeem-tcp-token", methods=["POST"])
def kemtls_redeem_tcp_token():
    """Retired legacy path: caller-supplied JWT public keys are not trusted."""
    return jsonify({
        "success": False,
        "error": "legacy_token_redemption_disabled",
        "message": "Use the supported one-time encrypted browser login flow.",
    }), 410


@app.route("/kemtls/handshake-mutual", methods=["POST"])
def kemtls_handshake_mutual():
    """Retired local-only demo; it did not authenticate an independent peer."""
    return jsonify({
        "success": False,
        "error": "local_mutual_auth_demo_disabled",
        "message": "This single-process demonstration is not a peer-authentication protocol.",
    }), 410


@app.route("/api/benchmark/pqtls-comparison", methods=["POST"])
@login_required
def api_benchmark_pqtls():
    """Run a KEM-only vs KEM+signature component-operation model, not a protocol benchmark."""
    try:
        import sys
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if project_root not in sys.path:
            sys.path.insert(0, project_root)
        from metrics.benchmark import benchmark_pqtls_emulation

        request_data = request.get_json(silent=True) or {}
        iterations = request_data.get("iterations", 500)
        if isinstance(iterations, bool) or not isinstance(iterations, int):
            return jsonify({"success": False, "error": "iterations must be an integer"}), 400
        if not 10 <= iterations <= 5000:
            return jsonify({"success": False, "error": "iterations must be between 10 and 5000"}), 400

        result = benchmark_pqtls_emulation(iterations=iterations)
        delta = result.get("modeled_component_delta_ms")
        log_event("Benchmark", f"Component-operation model completed; added Sign+Verify mean={delta} ms", "PASS", "INFO")
        return jsonify({
            "success": True,
            "measurement_type": "component-operation model only",
            "data": result,
            "disclaimer": (
                "These are not complete KEMTLS, TLS 1.3, or PQ-TLS protocol measurements. "
                "Do not derive protocol latency or security claims from them."
            ),
        })
    except Exception:
        app.logger.exception("Component benchmark failed")
        log_event("Benchmark", "Component benchmark failed", "FAIL", "ERROR")
        return jsonify({"success": False, "error": "component_benchmark_failed"}), 500


@app.route("/api/test/tcp-kemtls", methods=["POST"])
@login_required
def api_test_tcp_kemtls():
    """Run opt-in local TCP identity/channel and OIDC integration checks.

    This test uses only explicitly configured credentials and does not return
    authorization codes or token material to the dashboard.
    """
    test_username = os.environ.get("QUANTUMSHIELD_TEST_USERNAME", "admin").strip()
    test_password = os.environ.get("QUANTUMSHIELD_TEST_PASSWORD", "")
    if not test_password and test_username == "admin":
        test_password = os.environ.get("QUANTUMSHIELD_ADMIN_PASSWORD", "")
    if not test_username or not test_password or test_username not in OIDC_USERS:
        return jsonify({
            "success": False,
            "error": "test_credentials_not_configured",
            "message": "Configure QUANTUMSHIELD_TEST_USERNAME and QUANTUMSHIELD_TEST_PASSWORD for this optional test.",
        }), 503

    client = None
    try:
        import sys
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if project_root not in sys.path:
            sys.path.insert(0, project_root)
        from kemtls_client_tcp import KEMTLSTCPClient

        _get_tcp_server()
        client = KEMTLSTCPClient(server_host="127.0.0.1", server_port=19999)
        auth_response = client.authorize(
            username=test_username,
            password=test_password,
            client_id="tcp_test_client",
            state=os.urandom(16).hex(),
        )
        if auth_response.get("status") != "success" or not auth_response.get("auth_code"):
            return jsonify({"success": False, "error": "tcp_authorization_failed"}), 401

        token_response = client.get_token(
            auth_code=auth_response["auth_code"],
            client_id="tcp_test_client",
        )
        success = token_response.get("status") == "success" and bool(token_response.get("id_token"))
        log_event(
            "TCP-Prototype",
            "TCP encrypted OIDC integration test " + ("passed" if success else "failed"),
            "PASS" if success else "FAIL",
            "INFO",
        )
        return jsonify({
            "success": success,
            "transport": "experimental pinned-key TCP channel",
            "protocol_status": "prototype; not a standards-compliant TLS replacement",
            "message": "OIDC-style authorization-code and token exchange completed" if success else "TCP integration test failed",
        }), (200 if success else 502)
    except Exception:
        app.logger.exception("TCP prototype integration test failed")
        return jsonify({"success": False, "error": "tcp_integration_test_failed"}), 500
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                app.logger.exception("Failed to close TCP test client")


@app.route("/api/kemtls-tcp-login", methods=["POST"])
def api_kemtls_tcp_login():
    """Authenticate a browser login only from a one-time encrypted credential envelope.

    Plaintext username/password submissions and implicit demo credentials are rejected.
    The browser handshake's session is consumed atomically to prevent replay.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "invalid_request",
                        "message": "A JSON object is required"}), 400

    # Do not accept the old plaintext login path under any circumstances.
    if "username" in data or "password" in data:
        return jsonify({"success": False, "error": "plaintext_credentials_disabled",
                        "message": "Credentials must be sent inside encrypted_credentials"}), 400

    session_id = data.get("session_id")
    encrypted_credentials_hex = data.get("encrypted_credentials")
    if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
        return jsonify({"success": False, "error": "invalid_session",
                        "message": "A valid browser handshake session_id is required"}), 400
    if not isinstance(encrypted_credentials_hex, str) or not encrypted_credentials_hex:
        return jsonify({"success": False, "error": "missing_encrypted_credentials",
                        "message": "encrypted_credentials is required"}), 400
    if len(encrypted_credentials_hex) > 131072:
        return jsonify({"success": False, "error": "payload_too_large",
                        "message": "Encrypted credential payload is too large"}), 413

    # Consume the browser session exactly once; do not use the old pk_nonce or
    # raw shared-secret fallback paths.
    with _state_lock:
        session_info = kemtls_sessions.pop(session_id, None)

    if not isinstance(session_info, dict) or "channel" not in session_info:
        return jsonify({"success": False, "error": "invalid_session",
                        "message": "Browser handshake session is missing, expired, or already used"}), 401

    created_at = session_info.get("created_at", 0)
    if not isinstance(created_at, (int, float)) or time.time() - created_at > 300:
        return jsonify({"success": False, "error": "session_expired",
                        "message": "Browser handshake session expired; restart login"}), 401

    try:
        encrypted_credentials = bytes.fromhex(encrypted_credentials_hex)
        if len(encrypted_credentials) < 28:
            raise ValueError("Encrypted credentials are too short")
        decrypted = session_info["channel"].decrypt(encrypted_credentials)
        credentials = json.loads(decrypted.decode("utf-8"))
        if not isinstance(credentials, dict):
            raise ValueError("Credential payload must be a JSON object")
        username = credentials.get("username")
        password = credentials.get("password")
    except Exception:
        log_event("Browser-TCP-Login", "Encrypted credential decryption/validation failed", "FAIL", "HIGH")
        return jsonify({"success": False, "error": "decryption_failed",
                        "message": "Encrypted credentials could not be validated"}), 400

    if (
        not isinstance(username, str) or not username.strip()
        or not isinstance(password, str) or not password
    ):
        return jsonify({"success": False, "error": "missing_credentials",
                        "message": "Username and password are required inside the encrypted payload"}), 400

    username = username.strip()
    if username not in OIDC_USERS:
        log_event("Browser-TCP-Login", f"Login rejected for unconfigured account '{username}'", "FAIL", "HIGH")
        return jsonify({"success": False, "error": "invalid_credentials",
                        "message": "Invalid username or password"}), 401

    client = None
    try:
        import sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from kemtls_client_tcp import KEMTLSTCPClient

        log_event("Browser-TCP-Login", f"Encrypted browser TCP login requested for '{username}'", "INFO", "INFO")

        # Start (or reuse) the application-managed TCP bridge on port 19999.
        _get_tcp_server()
        client = KEMTLSTCPClient(server_host="127.0.0.1", server_port=19999)
        try:
            client.connect()
        except ConnectionRefusedError:
            return jsonify({"success": False, "error": "connection_refused",
                            "message": "The TCP KEMTLS server is unavailable"}), 503

        auth_response = client.authorize(
            username=username,
            password=password,
            client_id="browser_tcp_bridge",
        )
        if auth_response.get("status") != "success" or not auth_response.get("auth_code"):
            log_event("Browser-TCP-Login", f"Authentication failed for '{username}'", "FAIL", "HIGH")
            return jsonify({"success": False, "error": "auth_failed",
                            "message": "Invalid username or password"}), 401

        token_response = client.get_token(
            auth_code=auth_response["auth_code"],
            client_id="browser_tcp_bridge",
        )
        if token_response.get("status") != "success" or not token_response.get("id_token"):
            log_event("Browser-TCP-Login", f"Token exchange failed for '{username}'", "FAIL", "HIGH")
            return jsonify({"success": False, "error": "token_failed",
                            "message": "Authorization-code exchange failed"}), 401

        # The token endpoint validates and consumes the one-time authorization code.
        # Only create the browser session after that exchange succeeded.
        from web_demo.pq_crypto_real import SIG_ALG
        flask_session.clear()
        flask_session.update({
            "user": username,
            "username": username,
            "authenticated": True,
            "login_time": time.time(),
            "last_activity": time.time(),
            "login_method": "kemtls_tcp_bridge",
        })
        flask_session.permanent = True
        flask_session.modified = True

        log_event("Browser-TCP-Login", f"User '{username}' authenticated via TCP KEMTLS bridge", "PASS", "INFO")
        return jsonify({
            "success": True,
            "id_token": token_response["id_token"],
            "sig_algorithm": SIG_ALG,
            "message": "Login successful via TCP KEMTLS",
            "redirect": "/dashboard",
        })

    except Exception as exc:
        app.logger.exception("Browser TCP KEMTLS login failed")
        log_event("Browser-TCP-Login", "TCP KEMTLS login failed", "FAIL", "ERROR")
        return jsonify({"success": False, "error": "login_failed",
                        "message": "TCP KEMTLS login could not be completed"}), 500
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                app.logger.exception("Failed to close TCP KEMTLS client")


def _handle_kemtls_oidc(oidc_request, session_id):
    """Route decrypted OIDC requests to the appropriate handler."""
    if not isinstance(oidc_request, dict):
        return {"error": "invalid_request", "message": "A JSON object is required"}
    req_type = oidc_request.get("type", "")

    if req_type == "authorize":
        return _kemtls_authorize(oidc_request, session_id)
    elif req_type == "token":
        return _kemtls_token(oidc_request)
    elif req_type == "userinfo":
        return _kemtls_userinfo(oidc_request)
    else:
        return {"error": f"Unknown OIDC request type: {req_type}"}


def _kemtls_authorize(oidc_request, session_id):
    """OIDC-style authorization over the experimental encrypted channel."""
    if not isinstance(oidc_request, dict):
        return {"error": "invalid_request", "message": "A JSON object is required"}
    username = oidc_request.get("username", "")
    password = oidc_request.get("password", "")

    # OIDC Core 1.0 required parameters
    response_type = oidc_request.get("response_type", "code")
    state = oidc_request.get("state", "")
    redirect_uri = oidc_request.get("redirect_uri", "")
    client_id = oidc_request.get("client_id", "quantumshield-dashboard")
    nonce = oidc_request.get("nonce", os.urandom(16).hex())
    code_challenge = oidc_request.get("code_challenge", "")
    code_challenge_method = oidc_request.get("code_challenge_method", "S256")

    if response_type != "code":
        return {"error": "unsupported_response_type",
                "message": "Only response_type=code is supported"}

    # Exact redirect URI allowlist and mandatory PKCE S256 for every public client.
    validation_error = validate_authorization_request(
        OIDC_CLIENTS, client_id, redirect_uri,
        code_challenge, code_challenge_method,
    )
    if validation_error:
        return {"error": "invalid_request", "message": validation_error}
    if not isinstance(nonce, str) or len(nonce) < 16 or len(nonce) > 256:
        return {"error": "invalid_request", "message": "A nonce of 16-256 characters is required"}
    if not isinstance(state, str) or len(state) > 256:
        return {"error": "invalid_request", "message": "state must be a string of at most 256 characters"}

    # Authenticate user — constant-time hashed password comparison
    user = OIDC_USERS.get(username)
    if not user or not _verify_password(password, user["password_hash"]):
        log_event("Authentication", f"Login failed for '{username}' (KEMTLS channel)", "FAIL", "HIGH")
        return {"success": False, "message": "Invalid username or password"}

    log_event("Authentication", f"User '{username}' authenticated (KEMTLS encrypted channel)", "PASS", "INFO")

    auth_code = os.urandom(32).hex()
    auth_time = time.time()
    with _state_lock:
        if not reserve_nonce_once(
            _used_nonces, nonce, now=auth_time, lifetime_seconds=_NONCE_TTL
        ):
            return {"error": "invalid_request", "message": "nonce has already been used"}
        oidc_auth_codes[auth_code] = {
            "subject": username,
            "nonce": nonce,
            "created_at": auth_time,
            "kemtls_session": session_id,
            "state": state,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        }

    log_event("Authorization", f"Auth code issued for '{username}' (KEMTLS channel)", "PASS", "INFO")

    response_data = {
        "success": True,
        "message": "Authorization successful (KEMTLS encrypted channel)",
        "authorization": {
            "code": auth_code,
            "grant_type": "authorization_code",
            "scope": "openid profile email",
        }
    }
    if state:
        response_data["authorization"]["state"] = state

    return response_data


def _kemtls_token(oidc_request):
    """OIDC-style token exchange over the experimental encrypted channel."""
    if not isinstance(oidc_request, dict):
        return {"error": "invalid_request", "message": "A JSON object is required"}
    code = oidc_request.get("code", "")
    grant_type = oidc_request.get("grant_type", "")

    if grant_type != "authorization_code":
        return {"error": "unsupported_grant_type"}

    auth_entry, redemption_error = _consume_validated_authorization_code(
        code, oidc_request
    )
    if redemption_error:
        return {"error": "invalid_grant", "message": redemption_error}

    subject = auth_entry["subject"]
    nonce = auth_entry.get("nonce", "")

    session_id_or_bool = auth_entry.get("kemtls_session", "")
    if session_id_or_bool is True:
        session_hash = hashlib.sha256(b"web_session").hexdigest()
    elif session_id_or_bool:
        session_hash = hashlib.sha256(str(session_id_or_bool).encode()).hexdigest()
    else:
        session_hash = None

    # Issue access token first so at_hash can be included in ID token
    access_token_data = token_service.create_access_token(subject=subject, session_hash=session_hash)
    access_token_str = access_token_data["token"]

    # at_hash using SHA3-256
    at_hash_bytes = hashlib.sha3_256(access_token_str.encode()).digest()[:16]
    at_hash = base64.urlsafe_b64encode(at_hash_bytes).rstrip(b"=").decode()

    id_token_data = token_service.create_id_token(
        subject=subject,
        audience=auth_entry["client_id"],
        nonce=nonce,
        at_hash=at_hash,
        session_hash=session_hash,
    )

    with _state_lock:
        oidc_tokens[access_token_str] = {
            "subject": subject,
            "scope": "openid profile email",
            "exp": access_token_data["payload"]["exp"],
        }

    # Session fixation prevention
    _session_data = {
        "user": subject,
        "username": subject,
        "authenticated": True,
        "login_time": time.time(),
        "last_activity": time.time(),
    }
    flask_session.clear()
    flask_session.update(_session_data)
    flask_session.modified = True

    log_event("Token", f"Tokens issued for '{subject}' (KEMTLS channel, ML-DSA-65 signed)", "PASS", "INFO")

    return {
        "success": True,
        "id_token": id_token_data["token"],
        "access_token": access_token_str,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "openid profile email",
        "id_token_info": {
            "header": id_token_data["header"],
            "payload": id_token_data["payload"],
            "signature_algorithm": id_token_data["signature_algorithm"],
            "signature_size": id_token_data["signature_size"],
            "alg_note": id_token_data.get("alg_note"),
        },
        "transport": "KEMTLS encrypted channel (AES-256-GCM from ML-KEM-768 shared secret)",
    }


def _kemtls_userinfo(oidc_request):
    """Return user claims only for a valid, signed ML-DSA access token."""
    access_token = oidc_request.get("access_token", "")
    if not isinstance(access_token, str) or not access_token:
        return {"error": "invalid_token"}

    verified_claims = token_service.verify_access_token(access_token)
    if not isinstance(verified_claims, dict) or verified_claims.get("valid") is not True:
        return {"error": "invalid_token"}

    # Cryptographic validation is authoritative and survives process restarts
    # when the OIDC token-signing identity is persisted. This prototype does
    # not provide immediate token revocation; short token lifetimes are used.
    username = verified_claims["sub"]
    user = OIDC_USERS.get(username, {})
    return {
        "sub": username,
        "name": user.get("name", username),
        "email": user.get("email", ""),
        "email_verified": True,
        "transport": "experimental encrypted channel",
    }


# ═══════════════════════════════════════════════════════════════════════
#  Classical TLS Simulation Endpoints (Relocated)
#  ── COMPARISON PATH ONLY ────────────────────────────────────────────
#  The classical TLS simulation endpoints and HTTPS server block
#  have been moved to 'web_demo/tls_comparison_demo.py' for security compliance,
#  ensuring the main server logic has no dependency on classical public-key
#  cryptography primitives (RSA/ssl).
# ════════════════════════════════════════════════════════════════════════

try:
    from web_demo.tls_comparison_demo import setup_tls_comparison
    _generate_self_signed_cert, _run_tls_server, _TLS_PORT = setup_tls_comparison(
        app, OIDC_USERS, _verify_password, log_event, login_required
    )
except ImportError as e:
    print(f"[TLS-BRIDGE] Warning: Could not load comparison module: {e}")
    _TLS_PORT = 9443
    def _generate_self_signed_cert(): pass
    def _run_tls_server(): pass




# ── TLS comparison server startup (works under gunicorn AND local dev) ─────────
# gunicorn imports this file as a module (__name__ != '__main__'), so the
# if __name__ block below never runs on Render. This before_request hook fires
# exactly once on the first HTTP request, starting the TLS server in both cases.
_tls_server_started = False
_tls_start_lock = threading.Lock()


# ── KEMTLS OIDC Bridge startup (gunicorn-safe) ──────────────────────────────
# Mirrors the TLS server pattern: started once on first request so it works
# both under gunicorn (where __name__ != '__main__') and direct python runs.
_bridge_started = False
_bridge_start_lock = threading.Lock()


def _start_kemtls_tcp_bridge_once():
    """Start the public TCP prototype listener exactly once per app process."""
    global _bridge_started
    with _bridge_start_lock:
        if _bridge_started:
            return
        from kemtls_server_tcp import KEMTLSTCPServer
        bridge = KEMTLSTCPServer(host="0.0.0.0", port=9999)
        thread = threading.Thread(target=bridge.run, daemon=True, name="quantumshield-tcp-bridge")
        thread.start()
        _bridge_started = True


@app.before_request
def _start_tls_server_once():
    global _tls_server_started
    if not _tls_server_started:
        with _tls_start_lock:
            if not _tls_server_started:
                _tls_server_started = True
                _generate_self_signed_cert()
                threading.Thread(target=_run_tls_server, daemon=True).start()
    try:
        _start_kemtls_tcp_bridge_once()
    except Exception:
        app.logger.exception("Could not start native TCP prototype listener")

if __name__ == "__main__":
    # Generate self-signed cert for TLS comparison endpoint
    _generate_self_signed_cert()

    # Start HTTPS TLS server in background thread
    tls_thread = threading.Thread(target=_run_tls_server, daemon=True)
    tls_thread.start()

    # The transparent KEMTLS proxy has been merged directly into kemtls_server_tcp.py
    # Therefore, no external proxy needs to be launched here.

    # Start the TCP listener once. The same idempotent helper is used by the
    # before_request hook under Gunicorn, avoiding duplicate binds in local mode.
    try:
        _start_kemtls_tcp_bridge_once()
    except Exception:
        app.logger.exception("Could not start native TCP prototype listener")

    # Render sets the PORT environment variable; fallback to 9000 for local dev
    port = int(os.environ.get("PORT", 9000))

    print("Starting QuantumShield Server...")
    print(f"Landing page at:   http://localhost:{port}/")
    print(f"KEMTLS Login at:   http://localhost:{port}/kemtls-login")
    print(f"TLS Login at:      http://localhost:{port}/tls-login  (HTTPS API on port {_TLS_PORT})")
    print(f"Comparison at:     http://localhost:{port}/compare")
    print(f"Dashboard at:      http://localhost:{port}/dashboard")
    print(f"OIDC Discovery at: http://localhost:{port}/.well-known/openid-configuration")
    print(f"Experimental pinned-key TCP OIDC prototype: tcp://0.0.0.0:9999")

    # We use gunicorn in production (via Dockerfile), but this is here for local dev
    app.run(host='0.0.0.0', port=port, debug=True, use_reloader=False)
