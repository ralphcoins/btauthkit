import base64
import json
import unittest
from pathlib import Path

import btauthkit
from btauthkit import AuthError, InMemoryNonceStore, verify

_VECTORS = Path(__file__).parent.parent / "src" / "btauthkit" / "vectors"

_ERRORS = {
    "BadSignature": btauthkit.BadSignature,
    "WrongReceiver": btauthkit.WrongReceiver,
    "StaleRequest": btauthkit.StaleRequest,
    "ReplayedRequest": btauthkit.ReplayedRequest,
    "MalformedAuth": btauthkit.MalformedAuth,
}


class TestPortableVectors(unittest.TestCase):
    def test_adversarial_vectors_verify_offline(self):
        data = json.loads((_VECTORS / "adversarial.json").read_text())
        results = []
        for case in data["cases"]:
            body = base64.b64decode(case["body_base64"])
            store = InMemoryNonceStore()
            try:
                if case.get("prime_replay"):
                    verify(case["headers"], body, method=case["method"], path=case["path"],
                           self_hotkey_ss58=data["receiver_ss58"],
                           expected_crypto_type=case.get("crypto_type", data["crypto_type"]),
                           now_ns=int(data["reference_now_ns"]), nonce_store=store)
                verify(
                    case["headers"],
                    body,
                    method=case["method"],
                    path=case["path"],
                    self_hotkey_ss58=data["receiver_ss58"],
                    expected_crypto_type=case.get("crypto_type", data["crypto_type"]),
                    now_ns=int(data["reference_now_ns"]),
                    nonce_store=store,
                )
                got = "accept"
            except AuthError as exc:
                got = type(exc).__name__
            results.append((case["id"], got, case["expect"]))

        failures = [
            (cid, got, expect) for cid, got, expect in results if got != expect
        ]
        self.assertEqual(
            failures,
            [],
            "vector mismatches:\n"
            + "\n".join(f"{cid}: got {got!r}, expected {expect!r}" for cid, got, expect in failures),
        )
        self.assertEqual(len(results), 22)

    def test_golden_vectors_present(self):
        golden = json.loads((_VECTORS / "golden.json").read_text())
        self.assertEqual(len(golden["vectors"]), 2)
        self.assertEqual(golden["vectors"][0]["scheme"], "ed25519")
        self.assertEqual(golden["vectors"][1]["scheme"], "sr25519")
