# Withdrawn benchmark results

The previously committed `BenchmarkResults.pdf` has been removed from this remediation candidate because its aggregate protocol-comparison figures are not supported by a like-for-like protocol benchmark. Do not cite the earlier 1.08 ms, 1.38 ms, 21.6% faster, or 30% smaller results.

Run `python metrics/benchmark.py` on the measurement machine and review the generated raw output. The current benchmark is a component-operation model only, not a complete TLS, PQ-TLS, or KEMTLS handshake benchmark.
