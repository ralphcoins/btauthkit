"""A minimal btauth/1 validator client, stdlib only.

Replace ``generate()`` with your subnet's forward path. Discovery in a real
subnet comes from the metagraph (each neuron's served axon), not a hard-coded
URL; the signing is identical.
"""

import json
import urllib.error
import urllib.request

from btauthkit import CRYPTO_SR25519, Keypair, sign


def query(validator: Keypair, miner_hotkey: str, url: str, body: bytes) -> tuple[int, dict]:
    headers = sign(
        validator,
        method="POST",
        path="/generate",
        body=body,
        receiver_ss58=miner_hotkey,
    )
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--miner-hotkey", required=True)
    args = parser.parse_args()

    validator = Keypair.generate(CRYPTO_SR25519)
    status, payload = query(
        validator, args.miner_hotkey, args.url, b'{"prompt": "hello from validator"}'
    )
    print(f"validator hotkey: {validator.ss58_address}")
    print(f"status: {status}")
    print(f"response: {json.dumps(payload)}")


if __name__ == "__main__":
    main()
