#!/usr/bin/env python3
"""Primitive and component-operation benchmark for QuantumShield.

Measures ML-KEM and ML-DSA primitive operations, a local in-process
component demonstration, and token signing/verification. It does NOT measure
a complete KEMTLS, TLS 1.3, PQ-TLS, or end-to-end OIDC protocol.
All cryptographic primitive calls use liboqs; no protocol-level security or
performance claim should be inferred from these microbenchmarks.
"""

import hashlib
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import oqs

# Detect algorithms
_enabled_kems = oqs.get_enabled_kem_mechanisms()
_enabled_sigs = oqs.get_enabled_sig_mechanisms()
KEM_ALG = "ML-KEM-768" if "ML-KEM-768" in _enabled_kems else "Kyber768"
SIG_ALG = "ML-DSA-65" if "ML-DSA-65" in _enabled_sigs else "Dilithium3"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(BASE_DIR, "benchmark_report.json")


def _stats(values):
    """Compute statistics for a list of timing values."""
    if not values:
        return {}
    return {
        "count": len(values),
        "min_ms": round(min(values), 4),
        "max_ms": round(max(values), 4),
        "mean_ms": round(statistics.mean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "stdev_ms": round(statistics.stdev(values), 4) if len(values) > 1 else 0,
    }


def benchmark_kem(iterations=100):
    """Benchmark ML-KEM-768 keygen / encapsulation / decapsulation."""
    keygen_times = []
    encap_times = []
    decap_times = []

    for _ in range(iterations):
        # Keygen
        t0 = time.perf_counter()
        kem = oqs.KeyEncapsulation(KEM_ALG)
        pk = kem.generate_keypair()
        keygen_times.append((time.perf_counter() - t0) * 1000)

        # Encapsulation
        client_kem = oqs.KeyEncapsulation(KEM_ALG)
        t0 = time.perf_counter()
        ct, ss_enc = client_kem.encap_secret(pk)
        encap_times.append((time.perf_counter() - t0) * 1000)

        # Decapsulation
        t0 = time.perf_counter()
        ss_dec = kem.decap_secret(ct)
        decap_times.append((time.perf_counter() - t0) * 1000)

        assert ss_enc == ss_dec, "Shared secret mismatch!"

    return {
        "algorithm": KEM_ALG,
        "iterations": iterations,
        "keygen": _stats(keygen_times),
        "encapsulation": _stats(encap_times),
        "decapsulation": _stats(decap_times),
        "key_sizes": {
            "public_key_bytes": len(pk),
            "ciphertext_bytes": len(ct),
            "shared_secret_bytes": len(ss_enc),
        },
    }


def benchmark_sig(iterations=100):
    """Benchmark ML-DSA-65 keygen / signing / verification."""
    keygen_times = []
    sign_times = []
    verify_times = []

    message = hashlib.sha3_256(b"benchmark test message").digest()

    for _ in range(iterations):
        # Keygen
        t0 = time.perf_counter()
        sig = oqs.Signature(SIG_ALG)
        pk = sig.generate_keypair()
        keygen_times.append((time.perf_counter() - t0) * 1000)

        # Signing
        t0 = time.perf_counter()
        signature = sig.sign(message)
        sign_times.append((time.perf_counter() - t0) * 1000)

        # Verification
        verifier = oqs.Signature(SIG_ALG)
        t0 = time.perf_counter()
        valid = verifier.verify(message, signature, pk)
        verify_times.append((time.perf_counter() - t0) * 1000)

        assert valid, "Signature verification failed!"

    return {
        "algorithm": SIG_ALG,
        "iterations": iterations,
        "keygen": _stats(keygen_times),
        "signing": _stats(sign_times),
        "verification": _stats(verify_times),
        "key_sizes": {
            "public_key_bytes": len(pk),
            "signature_bytes": len(signature),
        },
    }


def benchmark_kem_mldsa_signature_demo(iterations=1000):
    """Measure a local ML-KEM + ML-DSA component demo, not a KEMTLS protocol.

    Long-lived server KEM and ML-DSA identity keys are generated once before
    timing. Each timed sample measures client encapsulation, server
    decapsulation, transcript signing and signature verification. There is no
    network, independent peer, TLS record layer, or protocol-level security
    claim in this measurement.
    """
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer")

    WARMUP = 20
    kem_server = oqs.KeyEncapsulation(KEM_ALG)
    kem_server_pk = kem_server.generate_keypair()
    signer = oqs.Signature(SIG_ALG)
    sig_server_pk = signer.generate_keypair()
    kem_client = oqs.KeyEncapsulation(KEM_ALG)
    verifier = oqs.Signature(SIG_ALG)

    handshake_times = []
    phase_times = {"encapsulation": [], "decapsulation": [], "signing": [], "verification": []}

    for _ in range(WARMUP):
        warm_ct, warm_client_ss = kem_client.encap_secret(kem_server_pk)
        warm_server_ss = kem_server.decap_secret(warm_ct)
        if warm_client_ss != warm_server_ss:
            raise RuntimeError("KEM warmup shared-secret mismatch")
        warm_transcript_hash = hashlib.sha3_256(kem_server_pk + warm_ct).digest()
        warm_signature = signer.sign(warm_transcript_hash)
        if not verifier.verify(warm_transcript_hash, warm_signature, sig_server_pk):
            raise RuntimeError("ML-DSA warmup verification failed")

    for _ in range(iterations):
        hs_start = time.perf_counter()
        t0 = time.perf_counter()
        ciphertext, client_secret = kem_client.encap_secret(kem_server_pk)
        phase_times["encapsulation"].append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        server_secret = kem_server.decap_secret(ciphertext)
        phase_times["decapsulation"].append((time.perf_counter() - t0) * 1000)
        if client_secret != server_secret:
            raise RuntimeError("KEM client/server shared-secret mismatch")

        transcript_hash = hashlib.sha3_256(kem_server_pk + ciphertext).digest()
        t0 = time.perf_counter()
        signature = signer.sign(transcript_hash)
        phase_times["signing"].append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        valid = verifier.verify(transcript_hash, signature, sig_server_pk)
        phase_times["verification"].append((time.perf_counter() - t0) * 1000)
        if not valid:
            raise RuntimeError("ML-DSA signature verification failed")

        handshake_times.append((time.perf_counter() - hs_start) * 1000)

    message_sizes = {
        "server_kem_public_key_bytes": len(kem_server_pk),
        "server_signature_public_key_bytes": len(sig_server_pk),
        "client_kem_ciphertext_bytes": len(ciphertext),
        "server_signature_bytes": len(signature),
    }
    message_sizes["total_bytes"] = sum(message_sizes.values())

    return {
        "measurement_type": "LOCAL COMPONENT DEMONSTRATION — NOT A COMPLETE KEMTLS/TLS HANDSHAKE",
        "iterations": iterations,
        "total_operation_time": _stats(handshake_times),
        "phases": {key: _stats(values) for key, values in phase_times.items()},
        "identity_key_setup": {
            "server_kem_keypairs_generated_before_timing": 1,
            "server_signature_keypairs_generated_before_timing": 1,
            "identity_key_generation_in_timed_samples": False,
        },
        "message_sizes_bytes": message_sizes,
        "security_limitations": [
            "Both KEM roles and signature verification are executed in one process.",
            "No network peer or TLS record layer is measured.",
            "This is not evidence of protocol authentication or production security.",
        ],
    }


# Backward-compatible function name for any local callers. Its output clearly
# labels the measurement as a component demo rather than a full KEMTLS handshake.
def benchmark_kemtls_handshake(iterations=1000):
    return benchmark_kem_mldsa_signature_demo(iterations=iterations)


def benchmark_pqtls_emulation(iterations=1000):
    """Compare KEM-only primitive operations with a KEM+ML-DSA component model.

    This is deliberately NOT described as a protocol or handshake benchmark.
    Server identity keys and signer/verifier objects are prepared outside the
    timed loop. Only the operations explicitly named in the returned report are
    included in each timed sample.
    """
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer")

    WARMUP = 20
    server_kem = oqs.KeyEncapsulation(KEM_ALG)
    server_kem_pk = server_kem.generate_keypair()
    client_kem = oqs.KeyEncapsulation(KEM_ALG)
    signer = oqs.Signature(SIG_ALG)
    signing_pk = signer.generate_keypair()
    verifier = oqs.Signature(SIG_ALG)

    kem_only_times = []
    signature_model_times = []
    sign_verify_overhead_times = []

    for _ in range(WARMUP):
        warm_ct, warm_client_ss = client_kem.encap_secret(server_kem_pk)
        warm_server_ss = server_kem.decap_secret(warm_ct)
        if warm_client_ss != warm_server_ss:
            raise RuntimeError("KEM component-model warmup failed")
        warm_digest = hashlib.sha3_256(server_kem_pk + warm_ct).digest()
        warm_signature = signer.sign(warm_digest)
        if not verifier.verify(warm_digest, warm_signature, signing_pk):
            raise RuntimeError("ML-DSA component-model warmup failed")

    for _ in range(iterations):
        baseline_start = time.perf_counter()
        ciphertext, client_secret = client_kem.encap_secret(server_kem_pk)
        server_secret = server_kem.decap_secret(ciphertext)
        baseline_ms = (time.perf_counter() - baseline_start) * 1000
        if client_secret != server_secret:
            raise RuntimeError("KEM-only baseline shared-secret mismatch")
        kem_only_times.append(baseline_ms)

        digest = hashlib.sha3_256(server_kem_pk + ciphertext).digest()
        extra_start = time.perf_counter()
        signature = signer.sign(digest)
        if not verifier.verify(digest, signature, signing_pk):
            raise RuntimeError("ML-DSA Sign+Verify model failed")
        extra_ms = (time.perf_counter() - extra_start) * 1000
        sign_verify_overhead_times.append(extra_ms)
        signature_model_times.append(baseline_ms + extra_ms)

    return {
        "iterations": iterations,
        "description": (
            "KEM-only primitive-operation baseline compared with the same KEM operations "
            "plus one ML-DSA Sign+Verify pair. This is a component model only."
        ),
        "methodology_disclaimer": (
            "Neither value is a live KEMTLS, TLS 1.3, or PQ-TLS protocol measurement. "
            "The baseline includes one ML-KEM encapsulation and one decapsulation using "
            "a pre-generated server identity key. The model adds one ML-DSA signing and "
            "one verification operation using a pre-generated signing key. Network, "
            "protocol framing, certificate processing, key schedule and round trips "
            "are excluded."
        ),
        "kem_only_baseline": _stats(kem_only_times),
        "kem_plus_signature_component_model": _stats(signature_model_times),
        "additional_sign_verify_operation_time": _stats(sign_verify_overhead_times),
        "additional_operation_counts_per_iteration": {
            "ml_dsa_sign": 1,
            "ml_dsa_verify": 1,
            "signing_key_generation": 0,
            "signer_verifier_construction": 0,
        },
        "identity_key_setup": {
            "server_kem_keypairs_before_timing": 1,
            "signing_keypairs_before_timing": 1,
            "identity_key_generation_in_timed_samples": False,
        },
        "modeled_component_delta_ms": round(
            statistics.mean(signature_model_times) - statistics.mean(kem_only_times), 4
        ),
    }


def benchmark_token_ops(iterations=1000):
    """Benchmark JWT token generation and verification with real PQ signatures."""
    WARMUP = 20
    from web_demo.pq_crypto_real import PQTokenService

    svc = PQTokenService()
    gen_times = []
    verify_times = []

    # Warmup
    for _ in range(WARMUP):
        r = svc.create_id_token("warmup", "warmup")
        verified = svc.verify_token(r["token"])
        if not isinstance(verified, dict) or verified.get("valid") is not True:
            raise RuntimeError("Token verification warmup failed")

    for _ in range(iterations):
        # Token generation
        t0 = time.perf_counter()
        result = svc.create_id_token("alice", "quantumshield-dashboard")
        gen_times.append((time.perf_counter() - t0) * 1000)

        # Token verification
        token = result["token"]
        t0 = time.perf_counter()
        payload = svc.verify_token(token)
        verify_times.append((time.perf_counter() - t0) * 1000)

        if not isinstance(payload, dict) or payload.get("valid") is not True:
            raise RuntimeError("Token verification failed")

    return {
        "iterations": iterations,
        "token_generation": _stats(gen_times),
        "token_verification": _stats(verify_times),
        "token_size_bytes": len(token.encode()),
    }


def generate_report():
    """Run all benchmarks and generate a comprehensive report."""
    import platform

    print("=" * 70)
    print("POST-QUANTUM CRYPTOGRAPHIC BENCHMARK")
    print("=" * 70)
    print(f"KEM: {KEM_ALG}  |  SIG: {SIG_ALG}")
    print()

    print("[1/4] Benchmarking KEM operations...")
    kem_results = benchmark_kem(iterations=100)
    print(f"      Mean encap: {kem_results['encapsulation']['mean_ms']:.3f} ms")
    print(f"      Mean decap: {kem_results['decapsulation']['mean_ms']:.3f} ms")

    print("[2/4] Benchmarking signature operations...")
    sig_results = benchmark_sig(iterations=100)
    print(f"      Mean sign:   {sig_results['signing']['mean_ms']:.3f} ms")
    print(f"      Mean verify: {sig_results['verification']['mean_ms']:.3f} ms")

    print("[3/5] Benchmarking local KEM + ML-DSA component demonstration...")
    handshake_results = benchmark_kem_mldsa_signature_demo(iterations=1000)
    print(f"      Mean component-operation time: {handshake_results['total_operation_time']['mean_ms']:.3f} ms")

    print("[4/5] Benchmarking token operations...")
    token_results = benchmark_token_ops(iterations=1000)
    print(f"      Mean token gen:    {token_results['token_generation']['mean_ms']:.3f} ms")
    print(f"      Mean token verify: {token_results['token_verification']['mean_ms']:.3f} ms")

    print("[5/5] Benchmarking KEM-only vs KEM+ML-DSA component model...")
    comparison_results = benchmark_pqtls_emulation(iterations=1000)
    print(f"      KEM-only operations: {comparison_results['kem_only_baseline']['mean_ms']:.3f} ms")
    print(f"      KEM + Sign/Verify:   {comparison_results['kem_plus_signature_component_model']['mean_ms']:.3f} ms")
    print(f"      Added Sign/Verify:   {comparison_results['modeled_component_delta_ms']:.3f} ms")

    report = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "kem_algorithm": KEM_ALG,
            "sig_algorithm": SIG_ALG,
            "liboqs_python_version": getattr(oqs, "__version__", "unknown"),
            "note": "Primitive/component-operation measurements only; no complete KEMTLS, TLS 1.3 or PQ-TLS protocol is benchmarked.",
        },
        "kem_benchmark": kem_results,
        "signature_benchmark": sig_results,
        "experimental_kem_mldsa_component_demo": handshake_results,
        "token_benchmark": token_results,
        "pqtls_comparison": comparison_results,
        "comparison_notes": {
            "reference": "Schardong et al., Post-Quantum OpenID Connect, IEEE/ACM 2023; "
                         "Wiggers, KEMTLS (IACR 2020/534)",
            "modelled_comparison": (
                f"COMPONENT MODEL ONLY: KEM-only={comparison_results['kem_only_baseline']['mean_ms']:.3f}ms, "
                f"KEM+ML-DSA={comparison_results['kem_plus_signature_component_model']['mean_ms']:.3f}ms, "
                f"component delta={comparison_results['modeled_component_delta_ms']:.3f}ms"
            ),
        },
    }

    # Also update the legacy report.json for backward compat
    legacy_report = {
        "timings": {
            "kem_signature_component_demo": [handshake_results["total_operation_time"]["mean_ms"]] * 3,
            "token_signing": [token_results["token_generation"]["mean_ms"]] * 3,
            "token_verification": [token_results["token_verification"]["mean_ms"]] * 3,
        },
        "real_crypto": True,
    }

    try:
        with open(REPORT_FILE, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n✓ Report saved to: {REPORT_FILE}")

        legacy_path = os.path.join(BASE_DIR, "report.json")
        with open(legacy_path, "w") as f:
            json.dump(legacy_report, f, indent=2)
        print(f"✓ Legacy report updated: {legacy_path}")
    except Exception as e:
        print(f"✗ Failed to save report: {e}")

    # Print summary table
    print("\n" + "=" * 70)
    print("BENCHMARK SUMMARY")
    print("=" * 70)
    print(f"\n{'Operation':<30} {'Mean (ms)':<12} {'Stdev (ms)':<12} {'N':<6}")
    print("-" * 60)
    print(f"{'KEM Keygen':<30} {kem_results['keygen']['mean_ms']:<12.3f} {kem_results['keygen']['stdev_ms']:<12.4f} {kem_results['keygen']['count']}")
    print(f"{'KEM Encapsulation':<30} {kem_results['encapsulation']['mean_ms']:<12.3f} {kem_results['encapsulation']['stdev_ms']:<12.4f} {kem_results['encapsulation']['count']}")
    print(f"{'KEM Decapsulation':<30} {kem_results['decapsulation']['mean_ms']:<12.3f} {kem_results['decapsulation']['stdev_ms']:<12.4f} {kem_results['decapsulation']['count']}")
    print(f"{'Signature Keygen':<30} {sig_results['keygen']['mean_ms']:<12.3f} {sig_results['keygen']['stdev_ms']:<12.4f} {sig_results['keygen']['count']}")
    print(f"{'Signing':<30} {sig_results['signing']['mean_ms']:<12.3f} {sig_results['signing']['stdev_ms']:<12.4f} {sig_results['signing']['count']}")
    print(f"{'Verification':<30} {sig_results['verification']['mean_ms']:<12.3f} {sig_results['verification']['stdev_ms']:<12.4f} {sig_results['verification']['count']}")
    print(f"{'KEM+ML-DSA local demo':<30} {handshake_results['total_operation_time']['mean_ms']:<12.3f} {handshake_results['total_operation_time']['stdev_ms']:<12.4f} {handshake_results['total_operation_time']['count']}")
    print(f"{'Token Generation':<30} {token_results['token_generation']['mean_ms']:<12.3f} {token_results['token_generation']['stdev_ms']:<12.4f} {token_results['token_generation']['count']}")
    print(f"{'Token Verification':<30} {token_results['token_verification']['mean_ms']:<12.3f} {token_results['token_verification']['stdev_ms']:<12.4f} {token_results['token_verification']['count']}")
    print("=" * 70)

    # ── Component-operation model; not a protocol comparison ─────────────
    print("\n" + "=" * 70)
    print("ML-KEM vs ML-KEM + ML-DSA — COMPONENT MODEL ONLY")
    print("=" * 70)
    print(f"  Method: {comparison_results['description']}")
    print(f"  Iterations: {comparison_results['iterations']}")
    print(f"  KEM-only mean: {comparison_results['kem_only_baseline']['mean_ms']:.3f} ms")
    print(f"  KEM + Sign/Verify mean: {comparison_results['kem_plus_signature_component_model']['mean_ms']:.3f} ms")
    print(f"  Added component operations: {comparison_results['modeled_component_delta_ms']:.3f} ms")
    print("  These values are not TLS/KEMTLS/PQ-TLS handshake results.")
    print("=" * 70)

    return report


if __name__ == "__main__":
    generate_report()
