"""End-to-end btauth/1 demo: one process, no external server, self-exiting.

Runs a miner (HTTP server) and a validator (client) in the same process,
exchanges one real signed request, shows a tampered request rejected, then
runs the full adversarial probe against the same miner. Run from the
repository root with the package installed:

    python examples/miner_validator/demo.py
"""

import json
import threading
import urllib.error
import urllib.request

from btauthkit import CRYPTO_SR25519, Keypair, sign
from btauthkit.probe import probe_url, print_results

from miner import build_server


def main():
    validator = Keypair.generate(CRYPTO_SR25519)
    miner = Keypair.generate(CRYPTO_SR25519)
    server = build_server(miner, validator.ss58_address, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/generate"

    print("=== btauth/1 signed request, end to end ===")
    print(f"miner hotkey (server):     {miner.ss58_address}")
    print(f"validator hotkey (client): {validator.ss58_address}")
    print()

    def post(send_body, sign_body=None):
        sign_body = send_body if sign_body is None else sign_body
        headers = sign(
            validator,
            method="POST",
            path="/generate",
            body=sign_body,
            receiver_ss58=miner.ss58_address,
        )
        request = urllib.request.Request(url, data=send_body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    body = b'{"prompt": "hello"}'
    headers = sign(
        validator,
        method="POST",
        path="/generate",
        body=body,
        receiver_ss58=miner.ss58_address,
    )
    print("--- headers the validator sends ---")
    for key in (
        "X-Bittensor-Version",
        "X-Bittensor-Hotkey",
        "X-Bittensor-Receiver",
        "X-Bittensor-Nonce",
        "X-Bittensor-Signature",
    ):
        print(f"  {key}: {headers[key]}")
    print()

    status, payload = post(body)
    print("--- legitimate request ---")
    print(f"  status: {status}")
    print(f"  miner verified caller: {payload['authenticated']}")
    print(f"  crypto scheme:         {payload['crypto']}")
    print()

    status, payload = post(send_body=b'{"prompt": "goodbye"}', sign_body=body)
    print("--- tampered request (body swapped after signing) ---")
    print(f"  status: {status}")
    print(f"  miner rejected with: {payload['error']}")
    print()

    print("=== live adversarial probe (same miner) ===")
    results = probe_url(url, miner.ss58_address, sender_seed=validator.seed)
    code = print_results(results, validator.ss58_address)

    server.shutdown()
    thread.join(timeout=5)
    print()
    print("done (server stopped, nothing left running)")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
