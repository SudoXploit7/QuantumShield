# QuantumShield Benchmark Methodology

## Status of previously published results

All earlier aggregate protocol-comparison results in this repository are withdrawn. In particular, do not cite the old values of 1.08 ms, 1.38 ms, 21.6% faster, 30% smaller, or the previous OIDC latency claims. The previous scripts did not measure complete comparable protocol implementations.

## What the current benchmark measures

Run:

```bash
python metrics/benchmark.py
```

The script measures individual ML-KEM and ML-DSA primitive operations using liboqs. Its comparison section is a component-operation model only: it times a pre-existing ML-KEM server identity key's encapsulation/decapsulation path, then models an additional ML-DSA Sign+Verify pair. It is **not** a live KEMTLS, TLS 1.3, or PQ-TLS handshake benchmark. It does not include network latency, packet framing, certificate processing, browser key wrapping, OIDC routing, or deployment overhead.

Key generation for long-lived server and certificate identities is performed outside the timed per-iteration handshake region and reported separately. Signer/verifier construction and warmup are also excluded from the additional per-iteration Sign+Verify timing.

## Reproducibility checklist

Record the CPU, OS, Python version, liboqs version, algorithm names, iteration counts, and raw JSON output from the same machine. Do not compare results from different machines as if they were controlled experiments. Publish new figures only after the benchmark completes successfully and the methodology is independently reviewed.

## Security note

A fast primitive-operation model does not demonstrate protocol security. QuantumShield remains an experimental prototype and is not a replacement for a standards-based TLS implementation.
