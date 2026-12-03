"""A minimal btauth/1-protected miner endpoint, stdlib only.

Run it on its own (it exits by itself after --exit-after seconds), or import
its ``build_server`` from demo.py. Real miners swap the toy ``generate``
handler for their model serving and pull the trusted validator set from the
metagraph; the authentication stays exactly this.
"""

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from btauthkit import (
    AuthError,
    CRYPTO_SR25519,
    Keypair,
    configure_verifier,
    verify,
)

MAX_BODY_BYTES = 10 * 1024 * 1024


class MinerHandler(BaseHTTPRequestHandler):
    miner = None
    protocol_version = "HTTP/1.1"

    def _respond(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            self._respond(400, {"error": "bad Content-Length"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._respond(413, {"error": "body too large"})
            return
        body = self.rfile.read(length)
        try:
            caller = verify(
                self.headers,
                body,
                method=self.command,
                path=self.path,
                self_hotkey_ss58=self.miner.ss58_address,
                max_body_bytes=MAX_BODY_BYTES,
            )
        except AuthError as exc:
            self._respond(401, {"error": str(exc)})
            return
        # Authentication says *who*; policy says *whether*. The old Axon
        # blacklist_fn was "is this a validator with real stake" — a metagraph
        # lookup. The demo accepts the one known validator hotkey.
        if caller.hotkey_ss58 != self.trusted_validator:
            self._respond(403, {"error": "unwelcome caller"})
            return
        self._respond(200, {"authenticated": caller.hotkey_ss58, "crypto": caller.crypto_type})

    def log_message(self, *args):
        pass

    do_GET = do_POST


def build_server(miner: Keypair, validator_ss58: str, port: int = 0) -> ThreadingHTTPServer:
    configure_verifier(miner.ss58_address, {validator_ss58: CRYPTO_SR25519})
    handler = type("Handler", (MinerHandler,), {"miner": miner, "trusted_validator": validator_ss58})
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--exit-after", type=float, default=0.0)
    parser.add_argument("--validator-seed", help="throwaway 32-byte hex seed for the probe")
    args = parser.parse_args()

    miner = Keypair.generate(CRYPTO_SR25519)
    validator = Keypair.from_seed(bytes.fromhex(args.validator_seed), CRYPTO_SR25519) if args.validator_seed else Keypair.generate(CRYPTO_SR25519)
    server = build_server(miner, validator.ss58_address, args.port)
    print(f"miner hotkey:   {miner.ss58_address}")
    print(f"trusted validator: {validator.ss58_address}")
    print(f"listening on:   http://127.0.0.1:{server.server_address[1]}/generate")

    if args.exit_after > 0:
        threading.Timer(args.exit_after, server.shutdown).start()
    server.serve_forever()
    print("miner stopped")


if __name__ == "__main__":
    main()
