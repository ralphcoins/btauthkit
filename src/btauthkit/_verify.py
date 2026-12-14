"""Verify a btauth/1 request in the documented five-step order.

Order matters: shape, receiver, freshness, signature, replay. The replay store
is consulted only after the signature verifies, so unauthenticated traffic
cannot poison it. Every failure on attacker-controlled input raises an
``AuthError`` subclass — never a bare ``ValueError`` or ``IndexError`` — so a
framework that catches ``AuthError`` and maps it to 401/403 cannot turn a
malformed request into a 500.
"""

import time
from typing import Callable, Mapping, NamedTuple

from . import _crypto, _errors
from ._crypto import CRYPTO_ED25519, CRYPTO_SR25519
from ._nonce import InMemoryNonceStore, NonceStore
from ._payload import build_payload
from ._ss58 import ss58_decode

_VERIFIER_CONFIG: dict[str, dict[str, str]] = {}
_DEFAULT_STORE = InMemoryNonceStore()

# Generous but bounded: a 32-byte key SS58-encodes to well under 64 chars, a
# nanosecond nonce to 19 digits, and a signature is exactly 0x + 64 bytes.
_MAX_HOTKEY_LEN = 64
_MAX_NONCE_LEN = 32
_MAX_CRYPTO_LEN = 32
_MAX_RECEIVER_LEN = 64
_MAX_VERSION_LEN = 8
_DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024


class Caller(NamedTuple):
    """A verified caller. ``decision`` is the policy's answer when one ran."""

    hotkey_ss58: str
    nonce_ns: int
    crypto_type: str
    decision: object | None = None


def configure_verifier(
    hotkey_ss58: str, trusted_sender_schemes: Mapping[str, str]
) -> None:
    """Register the trusted crypto type for each sender hotkey.

    Load this from server-owned configuration or a synchronized account
    registry. Never derive the scheme from the request headers: the
    ``X-Bittensor-Crypto`` header is attacker-controlled.
    """
    if not isinstance(hotkey_ss58, str) or not hotkey_ss58:
        raise ValueError("receiver hotkey must be a nonempty SS58 string")
    schemes = dict(trusted_sender_schemes)
    for sender, crypto_type in schemes.items():
        if not isinstance(sender, str) or not sender:
            raise ValueError("sender hotkey must be a nonempty SS58 string")
        if crypto_type not in (CRYPTO_SR25519, CRYPTO_ED25519):
            raise ValueError(f"unsupported trusted crypto type: {crypto_type!r}")
    _VERIFIER_CONFIG[hotkey_ss58] = schemes


def clear_verifier(hotkey_ss58: str) -> None:
    _VERIFIER_CONFIG.pop(hotkey_ss58, None)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            if not isinstance(value, str):
                raise _errors.MalformedAuth(f"{name} is not a string")
            return value
    return None


def _parse_nonce(raw_nonce: str) -> int:
    if not isinstance(raw_nonce, str):
        raise _errors.MalformedAuth("nonce is not a string")
    if len(raw_nonce) > _MAX_NONCE_LEN:
        raise _errors.MalformedAuth("nonce is too long")
    try:
        nonce = int(raw_nonce)
    except ValueError:
        raise _errors.MalformedAuth("nonce is not a decimal integer") from None
    if nonce < 0:
        raise _errors.MalformedAuth("nonce must not be negative")
    return nonce


def _resolve_scheme(crypto_header: str | None) -> str:
    if crypto_header is None:
        return CRYPTO_SR25519
    if crypto_header == "ed25519":
        return CRYPTO_ED25519
    if crypto_header in ("hashed", "hashed-ed25519"):
        raise _errors.BadSignature("hashed keys are not supported")
    raise _errors.MalformedAuth("unknown crypto header")


def verify(
    headers: Mapping[str, str],
    body: bytes,
    *,
    method: str,
    path: str,
    self_hotkey_ss58: str,
    expected_crypto_type: str | None = None,
    max_age: float = 10.0,
    allowed_skew: float = 2.0,
    require_receiver: bool = True,
    nonce_store: NonceStore | None = None,
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    now_ns: int | None = None,
    policy: Callable[[str], object] | None = None,
) -> Caller:
    """Authenticate a request; return the verified caller or raise AuthError.

    ``method`` and ``path`` must be the wire form the server actually received
    (uppercase method, percent-encoded target with query string). ``body`` is
    the raw received bytes, before any parsing.

    ``policy`` is optional and runs only after the signature and replay checks
    pass, with the authenticated hotkey SS58 string. A policy answers *whether*
    this caller may be served, which authentication cannot: return an object
    with an ``allowed`` attribute (``btauthkit.subnet.Decision`` is one) or a
    plain bool. A refusal raises ``NotAuthorized``, an ``AuthError`` subclass,
    carrying the policy's ``reason`` and ``detail``; a policy that raises is a
    server bug and propagates.
    """
    if not isinstance(body, (bytes, bytearray)):
        raise _errors.MalformedAuth("body must be bytes")
    if len(body) > max_body_bytes:
        raise _errors.MalformedAuth("body exceeds the size limit")

    lowered = {}
    for key, value in headers.items():
        if not isinstance(key, str):
            raise _errors.MalformedAuth("header name is not a string")
        lowered[key.lower()] = value

    # 1. Shape
    version = lowered.get("x-bittensor-version")
    if not isinstance(version, str) or version != "1":
        raise _errors.MalformedAuth("missing or unsupported X-Bittensor-Version")

    hotkey = lowered.get("x-bittensor-hotkey")
    if not isinstance(hotkey, str) or not hotkey or len(hotkey) > _MAX_HOTKEY_LEN:
        raise _errors.MalformedAuth("missing or oversized X-Bittensor-Hotkey")

    raw_nonce = lowered.get("x-bittensor-nonce")
    if raw_nonce is None:
        raise _errors.MalformedAuth("missing X-Bittensor-Nonce")
    nonce = _parse_nonce(raw_nonce)

    crypto_header = lowered.get("x-bittensor-crypto")
    if crypto_header is not None and (
        not isinstance(crypto_header, str) or len(crypto_header) > _MAX_CRYPTO_LEN
    ):
        raise _errors.MalformedAuth("oversized X-Bittensor-Crypto")
    scheme = _resolve_scheme(crypto_header)

    trusted = expected_crypto_type
    if trusted is None:
        trusted = _VERIFIER_CONFIG.get(self_hotkey_ss58, {}).get(hotkey)
        if trusted is None:
            raise _errors.BadSignature("no trusted crypto type configured for sender")
    if trusted != scheme:
        raise _errors.BadSignature("declared scheme does not match the trusted sender scheme")

    raw_signature = lowered.get("x-bittensor-signature")
    if raw_signature is None:
        raise _errors.MalformedAuth("missing X-Bittensor-Signature")
    if not isinstance(raw_signature, str) or not (
        raw_signature.startswith("0x")
        and len(raw_signature) == 130
        and all(c in "0123456789abcdef" for c in raw_signature[2:])
    ):
        raise _errors.MalformedAuth("signature is not 0x + 64-byte lowercase hex")
    try:
        signature = bytes.fromhex(raw_signature[2:])
    except ValueError:
        raise _errors.MalformedAuth("signature is not hex") from None

    # 2. Receiver
    receiver = lowered.get("x-bittensor-receiver")
    if receiver is None:
        if require_receiver:
            raise _errors.WrongReceiver("missing X-Bittensor-Receiver")
    else:
        if not isinstance(receiver, str) or len(receiver) > _MAX_RECEIVER_LEN:
            raise _errors.MalformedAuth("oversized X-Bittensor-Receiver")
        if receiver != self_hotkey_ss58:
            raise _errors.WrongReceiver("request was signed for a different receiving hotkey")

    # 3. Freshness (integer comparison, no float division that can overflow)
    if now_ns is None:
        now_ns = time.time_ns()
    if now_ns - nonce > max_age * 1e9:
        raise _errors.StaleRequest("nonce is older than the freshness window")
    if nonce - now_ns > allowed_skew * 1e9:
        raise _errors.StaleRequest("nonce is more than the allowed skew in the future")

    # 4. Signature
    try:
        _, public_key = ss58_decode(hotkey)
    except (ValueError, IndexError, UnicodeError, OverflowError):
        raise _errors.MalformedAuth("invalid hotkey address") from None

    try:
        payload = build_payload(
            scheme=scheme,
            method=method,
            path=path,
            body=body,
            nonce_ns=nonce,
            sender_ss58=hotkey,
            receiver_ss58=receiver,
        )
    except (AttributeError, TypeError, ValueError, UnicodeError, OverflowError):
        raise _errors.MalformedAuth("cannot build signing payload") from None

    try:
        valid = _crypto.verify(signature, payload, public_key, scheme)
    except (ValueError, IndexError, OverflowError, TypeError, UnicodeError):
        raise _errors.BadSignature("signature verification failed") from None
    if not valid:
        raise _errors.BadSignature("signature verification failed")

    # 5. Replay
    store = nonce_store if nonce_store is not None else _DEFAULT_STORE
    retention = getattr(store, "retention", None)
    if retention is not None and max_age + allowed_skew > retention:
        raise ValueError(
            f"nonce store retention {retention:g}s is shorter than the freshness "
            f"window {max_age + allowed_skew:g}s"
        )
    if not store.check_and_store(hotkey, nonce):
        raise _errors.ReplayedRequest("this nonce was already accepted from this hotkey")

    caller = Caller(hotkey_ss58=hotkey, nonce_ns=nonce, crypto_type=scheme)
    if policy is not None:
        decision = policy(hotkey)
        allowed = getattr(decision, "allowed", decision)
        if not allowed:
            raise _errors.NotAuthorized(
                getattr(decision, "reason", "not_authorized"),
                getattr(decision, "detail", None),
            )
        caller = caller._replace(decision=decision)
    return caller
