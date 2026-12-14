"""Framework glue for FastAPI servers and httpx clients.

Both are optional: import this module only when FastAPI or httpx is installed.
They mirror the recipes in the official signed-requests guide.
"""

from typing import Callable

import httpx

from . import AuthError, Caller, Keypair, NotAuthorized, sign, verify


def fastapi_auth(
    *,
    self_hotkey_ss58: str,
    expected_crypto_type: str | None = None,
    max_age: float = 10.0,
    allowed_skew: float = 2.0,
    max_body_bytes: int = 10 * 1024 * 1024,
    policy: Callable | None = None,
) -> Callable:
    """Build a FastAPI dependency that authenticates a btauth/1 request.

    Wire it as ``caller: Caller = Depends(fastapi_auth(self_hotkey_ss58=...))``.
    A failed authentication raises ``HTTPException(401)`` with the AuthError
    message. ``policy`` (see :func:`btauthkit.verify`) runs after authentication
    and, when it refuses the caller, raises ``HTTPException(403)`` with the
    policy's reason code.
    """
    try:
        from fastapi import HTTPException, Request  # noqa: PLC0415
    except ImportError as exc:
        raise ImportError("fastapi_auth requires fastapi") from exc

    async def authenticate(request: Request) -> Caller:
        body = await request.body()
        target = request.scope.get("raw_path", request.scope.get("path")).decode()
        query = request.scope.get("query_string", b"")
        if query:
            target += "?" + query.decode()
        try:
            return verify(
                request.headers,
                body,
                method=request.method,
                path=target,
                self_hotkey_ss58=self_hotkey_ss58,
                expected_crypto_type=expected_crypto_type,
                max_age=max_age,
                allowed_skew=allowed_skew,
                max_body_bytes=max_body_bytes,
                policy=policy,
            )
        except NotAuthorized as exc:
            raise HTTPException(
                status_code=403,
                detail={"error": str(exc), "reason": exc.reason, "detail": exc.detail},
            ) from exc
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    return authenticate


class HotkeyAuth(httpx.Auth):
    """An ``httpx.Auth`` that signs each request with a fresh btauth/1 nonce.

    Usage: ``httpx.post(url, auth=HotkeyAuth(key, receiver_ss58=miner_hotkey))``.
    Retry at the application level: transport-level retries resend the same
    signed request and are rejected as replays.
    """

    requires_request_body = True

    def __init__(self, key: Keypair, receiver_ss58: str | None = None):
        if not isinstance(key, Keypair):
            raise TypeError("HotkeyAuth requires a btauthkit.Keypair")
        self._key = key
        self._receiver = receiver_ss58

    def auth_flow(self, request):
        headers = sign(
            self._key,
            method=request.method,
            path=request.url.raw_path.decode(),
            body=request.content,
            receiver_ss58=self._receiver,
        )
        request.headers.update(headers)
        yield request
