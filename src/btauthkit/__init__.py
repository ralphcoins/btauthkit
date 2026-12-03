"""btauthkit: a reference implementation and conformance tester for Bittensor's
btauth/1 hotkey-signed HTTP request protocol.

The wire format is specified normatively in the Bittensor docs:

    https://www.bittensor.com/docs/guides/signed-requests

This library implements the protocol layer (payload construction, header
handling, the five-step verification order, and replay protection) and
delegates every signature operation to a vetted backend: ``cryptography`` for
ed25519 and ``py-sr25519-bindings`` (schnorrkel) for sr25519.
"""

from ._crypto import CRYPTO_ED25519, CRYPTO_SR25519, Keypair, is_small_order_ed25519
from ._errors import (
    AuthError,
    BadSignature,
    MalformedAuth,
    ReplayedRequest,
    StaleRequest,
    WrongReceiver,
)
from ._nonce import InMemoryNonceStore, NonceStore
from ._payload import body_hash, build_payload
from ._sign import sign
from ._ss58 import ss58_decode, ss58_encode
from ._verify import Caller, clear_verifier, configure_verifier, verify
from .probe import emit_vectors, probe_url

__all__ = [
    "AuthError",
    "BadSignature",
    "MalformedAuth",
    "ReplayedRequest",
    "StaleRequest",
    "WrongReceiver",
    "Caller",
    "CRYPTO_ED25519",
    "CRYPTO_SR25519",
    "InMemoryNonceStore",
    "Keypair",
    "NonceStore",
    "body_hash",
    "build_payload",
    "clear_verifier",
    "configure_verifier",
    "emit_vectors",
    "is_small_order_ed25519",
    "probe_url",
    "sign",
    "ss58_decode",
    "ss58_encode",
    "verify",
]

__version__ = "0.1.0"
