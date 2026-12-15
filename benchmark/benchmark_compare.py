"""Deprecated legacy TLS-vs-KEMTLS comparison benchmark.

The previous implementation compared a classical TLS simulation against a
single-process ML-KEM/ML-DSA demonstration and labelled the result as a full
KEMTLS/PQ-TLS protocol comparison. Those results were not methodologically
comparable and have been withdrawn. Use metrics/benchmark.py for primitive and
component-operation measurements only.
"""

import sys

DEPRECATION_MESSAGE = (
    "This legacy TLS-vs-KEMTLS comparison has been disabled because it did not "
    "measure like-for-like, complete protocols. Previous generated reports "
    "must not be cited. Use `python metrics/benchmark.py` for primitive and "
    "component-operation benchmarks only."
)


def run_full_comparison(*args, **kwargs):
    raise RuntimeError(DEPRECATION_MESSAGE)


def benchmark_auth_latency(*args, **kwargs):
    raise RuntimeError(DEPRECATION_MESSAGE)


def main() -> int:
    print(DEPRECATION_MESSAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
