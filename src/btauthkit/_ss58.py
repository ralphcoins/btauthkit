"""SS58 address encoding/decoding for 32-byte account keys.

SS58 is Substrate's address format. Bittensor hotkeys are 32-byte keys
(sr25519 or ed25519 public keys) encoded with the generic Substrate prefix 42.

This is address encoding, not signature cryptography. It is implemented here
so the library can derive a sender's public key from its SS58 hotkey without
pulling in a Substrate SDK.
"""

import hashlib

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {c: i for i, c in enumerate(_ALPHABET)}
_SS58_PREFIX = b"SS58PRE"
_GENERIC_PREFIX = 42
# A 32-byte key with a 2-byte prefix never exceeds this many characters.
_MAX_LENGTH = 64


def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    chars = []
    while n > 0:
        n, r = divmod(n, 58)
        chars.append(_ALPHABET[r])
    for byte in data:
        if byte == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    n = 0
    for c in text:
        if c not in _INDEX:
            raise ValueError(f"invalid base58 character: {c!r}")
        n = n * 58 + _INDEX[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    zeros = 0
    for c in text:
        if c == "1":
            zeros += 1
        else:
            break
    return b"\x00" * zeros + raw


def _prefix_bytes(prefix: int) -> bytes:
    if prefix < 64:
        return bytes([prefix])
    return bytes(
        [
            ((prefix & 0b00000000_11111100) >> 2) | 0b01000000,
            (prefix >> 8) | ((prefix & 0b00000000_00000011) << 6),
        ]
    )


def ss58_encode(account: bytes, prefix: int = _GENERIC_PREFIX) -> str:
    if len(account) != 32:
        raise ValueError("SS58 encoding supports only 32-byte account keys")
    body = _prefix_bytes(prefix) + account
    checksum = hashlib.blake2b(_SS58_PREFIX + body, digest_size=64).digest()[:2]
    return base58_encode(body + checksum)


def ss58_decode(address: str) -> tuple[int, bytes]:
    """Decode an SS58 address, returning ``(prefix, 32-byte account)``."""
    if not isinstance(address, str) or not address or len(address) > _MAX_LENGTH:
        raise ValueError("invalid SS58 address length")
    raw = base58_decode(address)
    if len(raw) < 3:
        raise ValueError("invalid SS58 address")
    first = raw[0]
    if first & 0b01000000:
        if len(raw) < 4:
            raise ValueError("invalid SS58 address")
        prefix = (
            ((first & 0b00111111) << 2)
            | (raw[1] >> 6)
            | ((raw[1] & 0b00111111) << 8)
        )
        account = raw[2:-2]
    else:
        prefix = first
        account = raw[1:-2]
    checksum = raw[-2:]
    expected = hashlib.blake2b(_SS58_PREFIX + raw[:-2], digest_size=64).digest()[:2]
    if checksum != expected:
        raise ValueError("invalid SS58 checksum")
    if len(account) != 32:
        raise ValueError("expected a 32-byte account key")
    return prefix, account
