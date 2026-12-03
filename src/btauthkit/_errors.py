"""Error classes for the btauth/1 protocol.

The five subclasses mirror the error taxonomy in the official specification:
https://www.bittensor.com/docs/guides/signed-requests
"""


class AuthError(Exception):
    """Base class for every authentication failure."""


class MalformedAuth(AuthError):
    """A required header is missing, unparseable, or conflicts with the scheme."""


class WrongReceiver(AuthError):
    """The request is addressed to a different hotkey, or is unbound."""


class StaleRequest(AuthError):
    """The nonce is outside the allowed freshness window."""


class ReplayedRequest(AuthError):
    """The (hotkey, nonce) pair was already accepted."""


class BadSignature(AuthError):
    """The signature does not verify, or no trusted scheme exists for the sender."""
