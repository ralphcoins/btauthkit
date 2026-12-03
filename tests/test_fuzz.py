import os
import random
import unittest

from btauthkit import (
    AuthError,
    BadSignature,
    CRYPTO_ED25519,
    CRYPTO_SR25519,
    InMemoryNonceStore,
    Keypair,
    sign,
    ss58_encode,
    verify,
)


class TestAttackerInputRobustness(unittest.TestCase):
    """verify() must raise AuthError (never a bare ValueError/IndexError/etc.)
    for any attacker-controllable input."""

    def setUp(self):
        self.receiver = Keypair.generate(CRYPTO_SR25519)
        self.sender = Keypair.generate(CRYPTO_SR25519)
        self.now = 1_752_076_800_000_000_000

    def _verify(self, headers, body=b"", expected=CRYPTO_SR25519):
        return verify(
            headers,
            body,
            method="POST",
            path="/x",
            self_hotkey_ss58=self.receiver.ss58_address,
            expected_crypto_type=expected,
            now_ns=self.now,
            nonce_store=InMemoryNonceStore(),
        )

    def _assert_auth_error(self, headers, body=b"", expected=CRYPTO_SR25519):
        try:
            self._verify(headers, body, expected)
        except AuthError:
            return
        self.fail("verify() accepted attacker input")

    def _base_headers(self):
        return sign(
            self.sender,
            method="POST",
            path="/x",
            body=b"",
            receiver_ss58=self.receiver.ss58_address,
            nonce_ns=self.now,
        )

    def test_random_signatures_never_leak_non_auth_error(self):
        for _ in range(200):
            headers = self._base_headers()
            headers["X-Bittensor-Signature"] = "0x" + os.urandom(64).hex()
            self._assert_auth_error(headers)

    def test_random_public_keys_never_leak_non_auth_error(self):
        for _ in range(200):
            headers = self._base_headers()
            headers["X-Bittensor-Hotkey"] = ss58_encode(os.urandom(32))
            headers["X-Bittensor-Signature"] = "0x" + os.urandom(64).hex()
            self._assert_auth_error(headers)

    def test_random_nonce_strings_never_leak_non_auth_error(self):
        for _ in range(200):
            headers = self._base_headers()
            headers["X-Bittensor-Nonce"] = "".join(
                random.choice("0123456789-+ _abcdef") for _ in range(random.randint(0, 40))
            )
            self._assert_auth_error(headers)

    def test_random_hotkeys_never_leak_non_auth_error(self):
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        for _ in range(200):
            headers = self._base_headers()
            headers["X-Bittensor-Hotkey"] = "".join(
                random.choice(alphabet) for _ in range(random.randint(0, 90))
            )
            self._assert_auth_error(headers)

    def test_random_bodies_never_leak_non_auth_error(self):
        # Sign a fixed non-empty body so a random body can only be accepted if
        # it is byte-identical, which is the correct behaviour.
        headers = sign(
            self.sender,
            method="POST",
            path="/x",
            body=b"the body that was signed",
            receiver_ss58=self.receiver.ss58_address,
            nonce_ns=self.now,
        )
        for _ in range(50):
            self._assert_auth_error(headers, body=os.urandom(random.randint(0, 512)))

    def test_random_ed25519_inputs_never_leak_non_auth_error(self):
        ed = Keypair.generate(CRYPTO_ED25519)
        for _ in range(200):
            headers = sign(
                ed, method="POST", path="/x", body=b"", nonce_ns=self.now,
                receiver_ss58=self.receiver.ss58_address,
            )
            headers["X-Bittensor-Signature"] = "0x" + os.urandom(64).hex()
            self._assert_auth_error(headers, expected=CRYPTO_ED25519)

    def test_ed25519_small_order_public_keys_rejected(self):
        identity = bytes([1]) + bytes(31)
        headers = {
            "X-Bittensor-Version": "1",
            "X-Bittensor-Hotkey": ss58_encode(identity),
            "X-Bittensor-Receiver": self.receiver.ss58_address,
            "X-Bittensor-Nonce": str(self.now),
            "X-Bittensor-Crypto": "ed25519",
            "X-Bittensor-Signature": "0x" + (identity + bytes(32)).hex(),
        }
        with self.assertRaises(BadSignature):
            self._verify(headers, expected=CRYPTO_ED25519)

    def test_all_small_order_encodings_rejected(self):
        from btauthkit._crypto import _SMALL_ORDER

        keys = list(_SMALL_ORDER) + [
            bytes.fromhex(h)
            for h in (
                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            )
        ]
        for enc in keys:
            headers = {
                "X-Bittensor-Version": "1",
                "X-Bittensor-Hotkey": ss58_encode(enc),
                "X-Bittensor-Receiver": self.receiver.ss58_address,
                "X-Bittensor-Nonce": str(self.now),
                "X-Bittensor-Crypto": "ed25519",
                "X-Bittensor-Signature": "0x" + (bytes([1]) + bytes(63)).hex(),
            }
            self._assert_auth_error(headers, expected=CRYPTO_ED25519)
