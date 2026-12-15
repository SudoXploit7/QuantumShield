"""Legacy bridge integration test retired.

The old kemtls_oidc_bridge module is not part of the current repository. The
supported TCP-to-Flask relay is implemented by kemtls_server_tcp.py and is
covered by tests/test_kemtls_oidc_e2e.py when configured integration services
are available.
"""
import pytest

pytest.skip(
    "Legacy kemtls_oidc_bridge module was removed; use the current TCP OIDC integration test.",
    allow_module_level=True,
)
