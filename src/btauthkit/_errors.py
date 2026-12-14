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


class NotAuthorized(AuthError):
    """The caller proved its identity, but the server's policy refused it.

    This is deliberately separate from a failed proof: HTTP frameworks should
    answer it with 403 rather than 401. ``reason`` is the policy's short code
    (for example ``not_registered``) and ``detail`` is whatever the policy
    attached (uid, stake, subnet, and so on).
    """

    def __init__(self, reason: str = "not_authorized", detail: dict | None = None):
        self.reason = reason
        self.detail = dict(detail or {})
        super().__init__(f"caller is not authorized: {reason}")
