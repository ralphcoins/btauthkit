"""A stdlib miner gateway: btauth/1 in front, metagraph policy behind it.

The gateway is the shape a real Bittensor miner needs: it authenticates the
caller with the signed-request protocol, then asks the metagraph policy
whether that hotkey belongs on this subnet. Authentication answers *who*;
policy answers *whether*.

Runnable on its own (it exits by itself after ``--exit-after`` seconds):

    python -m btauthkit.gateway --netuid 1 --snapshot data/... --port 8092 --exit-after 30

or importable, which is how the end-to-end example and the tests use it:

    server = build_server(miner_key, policy, port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from ._crypto import CRYPTO_ED25519, CRYPTO_SR25519, Keypair
from ._errors import AuthError, NotAuthorized
from ._nonce import InMemoryNonceStore, NonceStore
from ._verify import verify
from .subnet import (
    ENDPOINTS,
    MetagraphPolicy,
    Snapshot,
    fetch_metagraph,
    snapshot_path,
)

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024
# A handler thread holds one client at a time: a stalled or trickling body must
# not pin it forever. Bounds each socket read and the body as a whole.
DEFAULT_REQUEST_TIMEOUT = 10.0


def _policy_payload(decision) -> dict:
    """Serialize whatever the policy returned, which may be a plain bool."""
    if decision is None:
        return {}
    if callable(getattr(decision, "as_dict", None)):
        return decision.as_dict()
    payload = {"allowed": bool(getattr(decision, "allowed", decision))}
    for name in ("reason", "detail"):
        value = getattr(decision, name, None)
        if value is not None:
            payload[name] = value
    return payload


class _GatewayHandler(BaseHTTPRequestHandler):
    """POST handler shared by every server ``build_server`` returns.

    Responses are 200 (authenticated and allowed), 401 (authentication
    failed), 403 (authenticated but the policy refused), 408 when a body does
    not arrive within the server's timeout, or 400/413 for a request this
    server cannot even read. Nothing an attacker sends produces a 500 or a
    traceback.
    """

    protocol_version = "HTTP/1.1"
    server_version = "btauthkit-gateway"
    sys_version = ""
    timeout = DEFAULT_REQUEST_TIMEOUT

    def setup(self):
        self.timeout = self.server.request_timeout
        super().setup()

    def _respond(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, length: int) -> bytes | None:
        """Read ``length`` bytes, or return None when the client runs out of time.

        The socket timeout bounds each recv; the deadline bounds the body as a
        whole, so a client that trickles a byte per timeout cannot hold the
        handler thread open.
        """
        deadline = time.monotonic() + self.timeout
        chunks = []
        remaining = length
        while remaining:
            try:
                chunk = self.rfile.read1(min(remaining, 65536))
            except TimeoutError:
                return None
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if remaining and time.monotonic() > deadline:
                return None
        return b"".join(chunks)

    def _handle(self) -> None:
        declared = self.headers.get("Content-Length")
        if declared is None:
            length = 0
        else:
            try:
                length = int(declared)
            except (TypeError, ValueError):
                self.close_connection = True
                self._respond(400, {"error": "bad Content-Length"})
                return
        if length < 0:
            self.close_connection = True
            self._respond(400, {"error": "bad Content-Length"})
            return
        if length > self.server.max_body_bytes:
            self.close_connection = True
            self._respond(413, {"error": "body exceeds the size limit"})
            return
        body = b""
        if length:
            body = self._read_body(length)
            if body is None:
                self.close_connection = True
                self._respond(408, {"error": "body not received in time"})
                return
            if len(body) != length:
                self.close_connection = True
                self._respond(400, {"error": "truncated body"})
                return
        try:
            caller = verify(
                self.headers,
                body,
                method=self.command,
                path=self.path,
                self_hotkey_ss58=self.server.miner_hotkey,
                expected_crypto_type=self.server.expected_crypto_type,
                nonce_store=self.server.nonce_store,
                policy=self.server.policy,
                max_body_bytes=self.server.max_body_bytes,
            )
        except NotAuthorized as exc:
            self._respond(
                403,
                {"error": str(exc), "reason": exc.reason, "detail": exc.detail},
            )
            return
        except AuthError as exc:
            self._respond(401, {"error": str(exc)})
            return

        payload = {
            "caller": {"hotkey": caller.hotkey_ss58, "crypto_type": caller.crypto_type},
            "policy": _policy_payload(caller.decision),
        }
        if self.server.handler is not None:
            payload["result"] = self.server.handler(caller, body)
        self._respond(200, payload)

    def do_POST(self):  # noqa: N802 - http.server's naming
        try:
            self._handle()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:  # never answer attacker input with a traceback or a 500
            self.close_connection = True
            try:
                self._respond(400, {"error": "malformed request"})
            except OSError:
                pass

    # An authenticated POST endpoint still has to *answer* other methods, and it
    # must answer them as a rejection rather than a 501 from the base class.
    do_GET = do_POST
    do_PUT = do_POST
    do_DELETE = do_POST

    def log_message(self, *args):  # keep the demo output readable
        pass


class _GatewayServer(ThreadingHTTPServer):
    """A threading server that treats a client hang-up as routine."""

    daemon_threads = True
    allow_reuse_address = True
    request_timeout = DEFAULT_REQUEST_TIMEOUT

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def build_server(
    miner_key: Keypair,
    policy: MetagraphPolicy,
    *,
    handler: Callable | None = None,
    port: int = 0,
    host: str = "127.0.0.1",
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    expected_crypto_type: str | None = CRYPTO_SR25519,
    nonce_store: NonceStore | None = None,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
) -> ThreadingHTTPServer:
    """Build (but do not start) a gateway in front of ``policy``.

    ``handler(caller, body)`` runs only for an authenticated, allowed request;
    its return value is added to the response under ``"result"``. The server is
    returned unbound to any thread, so the caller decides how to run and stop
    it.

    ``request_timeout`` bounds how long one connection may take to deliver its
    headers and body; a body that misses the deadline gets a 408 and the
    connection is closed, so a slow client cannot hold a handler thread.
    """
    if not isinstance(miner_key, Keypair):
        raise TypeError("build_server needs a btauthkit.Keypair")
    if not callable(policy):
        raise TypeError("policy must be callable with a hotkey SS58 string")
    if expected_crypto_type not in (None, CRYPTO_SR25519, CRYPTO_ED25519):
        raise ValueError(f"unsupported expected_crypto_type: {expected_crypto_type!r}")
    if not request_timeout or request_timeout <= 0:
        raise ValueError("request_timeout must be a positive number of seconds")

    server = _GatewayServer((host, port), _GatewayHandler)
    server.miner_hotkey = miner_key.ss58_address
    server.policy = policy
    server.handler = handler
    server.max_body_bytes = int(max_body_bytes)
    server.expected_crypto_type = expected_crypto_type
    server.nonce_store = nonce_store if nonce_store is not None else InMemoryNonceStore()
    server.request_timeout = float(request_timeout)
    return server


def _default_snapshot_path(netuid: int) -> Path:
    return snapshot_path(f"testnet-netuid-{netuid}.json")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m btauthkit.gateway",
        description="Serve a metagraph-gated btauth/1 endpoint.",
    )
    parser.add_argument("--netuid", type=int, default=1)
    parser.add_argument("--network", choices=sorted(ENDPOINTS), default="test")
    parser.add_argument("--snapshot", help="committed snapshot to load (default: data/testnet-netuid-<n>.json)")
    parser.add_argument("--refresh", action="store_true", help="fetch a fresh metagraph instead of loading a file")
    parser.add_argument("--min-stake-tao", type=float, default=0.0)
    parser.add_argument("--no-require-permit", action="store_true")
    parser.add_argument("--allow-hotkey", action="append", default=[], help="test overlay: admit this hotkey even if it is not on the subnet")
    parser.add_argument("--port", type=int, default=8092)
    parser.add_argument("--exit-after", type=float, default=0.0, help="stop the server after this many seconds")
    parser.add_argument("--miner-seed", help="32-byte hex seed for the gateway hotkey (throwaway only)")
    args = parser.parse_args(argv)

    snapshot = None
    if args.refresh:
        snapshot = fetch_metagraph(args.netuid, args.network)
    if snapshot is None:
        path = args.snapshot if args.snapshot else _default_snapshot_path(args.netuid)
        snapshot = Snapshot.load(path)
    if snapshot.netuid != args.netuid:
        parser.error(f"snapshot is for netuid {snapshot.netuid}, not {args.netuid}")

    policy = MetagraphPolicy(
        snapshot,
        require_validator_permit=not args.no_require_permit,
        min_stake_tao=args.min_stake_tao,
        allow_hotkeys=args.allow_hotkey,
    )
    miner = (
        Keypair.from_seed(bytes.fromhex(args.miner_seed), CRYPTO_SR25519)
        if args.miner_seed
        else Keypair.generate(CRYPTO_SR25519)
    )
    server = build_server(miner, policy, port=args.port, handler=None)
    port = server.server_address[1]
    print(f"gateway hotkey: {miner.ss58_address}")
    print(f"policy:         {policy.summary()}")
    print(f"listening on:   http://127.0.0.1:{port}/")
    if policy.allow_hotkeys:
        print("note:           --allow-hotkey is a test overlay, not chain state")

    timer = None
    if args.exit_after > 0:
        timer = threading.Timer(args.exit_after, server.shutdown)
        timer.daemon = True
        timer.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if timer is not None:
            timer.cancel()
        server.server_close()
    print("gateway stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
