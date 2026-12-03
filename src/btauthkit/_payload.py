"""The byte-exact signing payload defined by the btauth/1 wire format."""

import hashlib

PROTOCOL = "btauth/1"
_NO_RECEIVER = "-"


def body_hash(body: bytes) -> str:
    """Lowercase hex SHA-256 of the raw body bytes."""
    return hashlib.sha256(body).hexdigest()


def build_payload(
    *,
    scheme: str,
    method: str,
    path: str,
    body: bytes,
    nonce_ns: int,
    sender_ss58: str,
    receiver_ss58: str | None,
) -> bytes:
    """The exact UTF-8 bytes the signature covers, exposed for pinning in tests.

    Eight newline-joined lines with no trailing newline: protocol version,
    signature scheme, uppercase method, the percent-encoded request target,
    the lowercase-hex SHA-256 of the raw body, the decimal nanosecond nonce,
    the sender SS58, and the receiver SS58 (``-`` when unbound).
    """
    lines = (
        PROTOCOL,
        scheme,
        method.upper(),
        path,
        hashlib.sha256(body).hexdigest(),
        str(int(nonce_ns)),
        sender_ss58,
        receiver_ss58 or _NO_RECEIVER,
    )
    return "\n".join(lines).encode("utf-8")
