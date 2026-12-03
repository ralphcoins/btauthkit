"""Produce the exact btauth/1 headers for a request."""

import time

from ._crypto import CRYPTO_ED25519, CRYPTO_SR25519, Keypair
from ._payload import build_payload

_VALID = (CRYPTO_SR25519, CRYPTO_ED25519)


def sign(
    key: Keypair,
    *,
    method: str,
    path: str,
    body: bytes = b"",
    receiver_ss58: str | None = None,
    nonce_ns: int | None = None,
) -> dict[str, str]:
    """Sign an outgoing request and return the headers to attach.

    ``method`` is the uppercase HTTP method. ``path`` must be the
    percent-encoded (wire) request target including the query string, exactly
    as sent. ``body`` is the raw request body bytes. ``receiver_ss58`` binds
    the request to the receiving hotkey; omit it for an unbound request.
    ``nonce_ns`` is injectable for tests; each retry must sign a fresh nonce.
    """
    if not isinstance(key, Keypair) or key.crypto_type not in _VALID:
        raise ValueError("sign() requires a sr25519 or ed25519 Keypair")

    nonce = time.time_ns() if nonce_ns is None else int(nonce_ns)
    payload = build_payload(
        scheme=key.crypto_type,
        method=method,
        path=path,
        body=body,
        nonce_ns=nonce,
        sender_ss58=key.ss58_address,
        receiver_ss58=receiver_ss58,
    )
    signature = key.sign(payload)

    headers = {
        "X-Bittensor-Version": "1",
        "X-Bittensor-Hotkey": key.ss58_address,
        "X-Bittensor-Nonce": str(nonce),
        "X-Bittensor-Signature": "0x" + signature.hex(),
    }
    if key.crypto_type == CRYPTO_ED25519:
        headers["X-Bittensor-Crypto"] = "ed25519"
    if receiver_ss58 is not None:
        headers["X-Bittensor-Receiver"] = receiver_ss58
    return headers
