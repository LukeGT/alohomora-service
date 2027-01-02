"""Stores one secret with python-keyring, for src/network/relay/tests/programs.rs.

The session bus has to be the test's own.
"""

from keyring.backends import SecretService

SecretService.Keyring().set_password("new", "user", "the value")
