import sys
import threading
import unittest
from pathlib import Path

from btauthkit import CRYPTO_SR25519, Keypair

_EXAMPLES = Path(__file__).parent.parent / "examples" / "miner_validator"
sys.path.insert(0, str(_EXAMPLES))

try:
    import fastapi  # noqa: F401
    import httpx  # noqa: F401

    HAVE = True
except ImportError:
    HAVE = False


@unittest.skipUnless(HAVE, "fastapi/httpx not installed")
class TestFrameworkGlue(unittest.TestCase):
    def setUp(self):
        self.validator = Keypair.generate(CRYPTO_SR25519)
        self.miner = Keypair.generate(CRYPTO_SR25519)

    def test_fastapi_dependency_accepts_and_rejects(self):
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient

        from btauthkit import sign
        from btauthkit.frameworks import fastapi_auth

        app = FastAPI()
        auth = fastapi_auth(
            self_hotkey_ss58=self.miner.ss58_address,
            expected_crypto_type=CRYPTO_SR25519,
        )

        @app.post("/generate")
        async def generate(caller=Depends(auth)):
            return {"caller": caller.hotkey_ss58, "nonce_ns": caller.nonce_ns}

        headers = sign(
            self.validator,
            method="POST",
            path="/generate",
            body=b'{"prompt": "hi"}',
            receiver_ss58=self.miner.ss58_address,
        )
        client = TestClient(app)
        ok = client.post("/generate", content=b'{"prompt": "hi"}', headers=headers)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["caller"], self.validator.ss58_address)

        tampered = dict(headers)
        tampered["X-Bittensor-Signature"] = "0x" + "00" * 64
        bad = client.post("/generate", content=b'{"prompt": "hi"}', headers=tampered)
        self.assertEqual(bad.status_code, 401)

    def test_httpx_auth_signs_requests(self):
        from miner import build_server

        from btauthkit.frameworks import HotkeyAuth

        server = build_server(self.miner, self.validator.ss58_address, port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}/generate"
        try:
            r = httpx.post(
                url,
                content=b'{"prompt": "via httpx"}',
                auth=HotkeyAuth(self.validator, receiver_ss58=self.miner.ss58_address),
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["authenticated"], self.validator.ss58_address)
        finally:
            server.shutdown()

    def test_fastapi_maps_policy_refusal_to_403(self):
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient

        from btauthkit import sign
        from btauthkit.frameworks import fastapi_auth
        from btauthkit.subnet import MetagraphPolicy, Snapshot

        snapshot = Snapshot.load(Path(__file__).parent.parent / "data" / "testnet-netuid-1.json")
        policy = MetagraphPolicy(snapshot, require_validator_permit=False)
        app = FastAPI()
        auth = fastapi_auth(
            self_hotkey_ss58=self.miner.ss58_address,
            expected_crypto_type=CRYPTO_SR25519,
            policy=policy,
        )

        @app.post("/generate")
        async def generate(caller=Depends(auth)):
            return {"caller": caller.hotkey_ss58}

        headers = sign(
            self.validator,
            method="POST",
            path="/generate",
            body=b'{"prompt": "hi"}',
            receiver_ss58=self.miner.ss58_address,
        )
        response = TestClient(app).post(
            "/generate", content=b'{"prompt": "hi"}', headers=headers
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["detail"]["reason"], "not_registered")
