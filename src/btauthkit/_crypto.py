"""Vetted signature backends.

ed25519 uses the ``cryptography`` package (RFC 8032). sr25519 uses
``py-sr25519-bindings``, the maintained Python binding of the schnorrkel
crate the Substrate and Bittensor ecosystems use, with the substrate signing
context (``b"substrate"``). No signature math is implemented in this library.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sr25519 import pair_from_seed as _sr_pair_from_seed
from sr25519 import sign as _sr_sign
from sr25519 import verify as _sr_verify

CRYPTO_SR25519 = "sr25519"
CRYPTO_ED25519 = "ed25519"
_SUPPORTED = (CRYPTO_SR25519, CRYPTO_ED25519)

# The eight canonical encodings of the Ed25519 8-torsion (small-order) points,
# matching libsodium's ``ge25519_has_small_order`` and Bittensor's own
# ``runtime/src/small_order.rs``. A signature under one of these public keys
# can verify for every message, so ed25519 verification rejects them before
# consulting the backend.
_SMALL_ORDER = [
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )
]


def is_small_order_ed25519(public_key: bytes) -> bool:
    """True if ``public_key`` is a key an Ed25519 verifier must reject.

    Covers the canonical small-order encodings and the non-canonical encodings
    of those same points (``y >= p``, e.g. ``edff...7f`` and ``eeff...7f``),
    which the backend accepts but must not be trusted.
    """
    if len(public_key) != 32:
        return False
    for enc in _SMALL_ORDER:
        if public_key[:31] == enc[:31] and (public_key[31] & 0x7F) == (enc[31] & 0x7F):
            return True
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    if y >= (1 << 255) - 19:
        return True
    return False


class Keypair:
    """A signing keypair for one hotkey (sr25519 or ed25519)."""

    def __init__(self, seed: bytes, crypto_type: str):
        if crypto_type not in _SUPPORTED:
            raise ValueError(f"unsupported crypto type: {crypto_type!r}")
        seed = bytes(seed)
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        self.seed = seed
        self.crypto_type = crypto_type
        if crypto_type == CRYPTO_SR25519:
            self._pk, self._sk = _sr_pair_from_seed(seed)
            self.public_key = bytes(self._pk)
        else:
            self._private = Ed25519PrivateKey.from_private_bytes(seed)
            self.public_key = self._private.public_key().public_bytes_raw()

    @classmethod
    def generate(cls, crypto_type: str = CRYPTO_SR25519) -> "Keypair":
        import os

        return cls(os.urandom(32), crypto_type)

    @classmethod
    def from_seed(cls, seed: bytes, crypto_type: str = CRYPTO_SR25519) -> "Keypair":
        return cls(seed, crypto_type)

    @property
    def ss58_address(self) -> str:
        from ._ss58 import ss58_encode

        return ss58_encode(self.public_key)

    def sign(self, message: bytes) -> bytes:
        if self.crypto_type == CRYPTO_SR25519:
            return bytes(_sr_sign((self._pk, self._sk), message))
        return self._private.sign(message)

    def verify(self, signature: bytes, message: bytes) -> bool:
        return verify(signature, message, self.public_key, self.crypto_type)


def verify(signature: bytes, message: bytes, public_key: bytes, crypto_type: str) -> bool:
    if crypto_type == CRYPTO_SR25519:
        return bool(_sr_verify(signature, message, public_key))
    if crypto_type == CRYPTO_ED25519:
        if is_small_order_ed25519(public_key):
            return False
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    raise ValueError(f"unsupported crypto type: {crypto_type!r}")
