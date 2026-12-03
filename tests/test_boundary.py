import unittest

from btauthkit import (
    BadSignature,
    CRYPTO_SR25519,
    InMemoryNonceStore,
    Keypair,
    StaleRequest,
    sign,
    verify,
)


class TestBoundaries(unittest.TestCase):
    def setUp(self):
        self.sender = Keypair.generate(CRYPTO_SR25519)
        self.receiver = Keypair.generate(CRYPTO_SR25519)
        self.now = 1_752_076_800_000_000_000

    def _verify(self, headers, body=b"", method="POST", path="/x", **kw):
        kw.setdefault("method", method)
        kw.setdefault("path", path)
        kw.setdefault("self_hotkey_ss58", self.receiver.ss58_address)
        kw.setdefault("expected_crypto_type", CRYPTO_SR25519)
        kw.setdefault("now_ns", self.now)
        kw.setdefault("nonce_store", InMemoryNonceStore())
        return verify(headers, body, **kw)

    def test_freshness_boundary_exact_max_age_accepted(self):
        headers = sign(
            self.sender, method="POST", path="/x", nonce_ns=self.now - 10_000_000_000,
            receiver_ss58=self.receiver.ss58_address,
        )
        self._verify(headers)  # must not raise

    def test_freshness_boundary_one_ns_past_rejected(self):
        headers = sign(
            self.sender, method="POST", path="/x",
            nonce_ns=self.now - 10_000_000_001,
            receiver_ss58=self.receiver.ss58_address,
        )
        with self.assertRaises(StaleRequest):
            self._verify(headers)

    def test_future_boundary_exact_skew_accepted(self):
        headers = sign(
            self.sender, method="POST", path="/x", nonce_ns=self.now + 2_000_000_000,
            receiver_ss58=self.receiver.ss58_address,
        )
        self._verify(headers)

    def test_percent_encoded_paths_round_trip(self):
        for path in ("/a%20b?q=1", "/caf%C3%A9?x=%F0%9F%98%80", "/p?q=a&b=%2F"):
            headers = sign(
                self.sender, method="POST", path=path, body=b"x", nonce_ns=self.now,
                receiver_ss58=self.receiver.ss58_address,
            )
            caller = self._verify(headers, body=b"x", path=path)
            self.assertEqual(caller.hotkey_ss58, self.sender.ss58_address)

    def test_decoded_path_rejected(self):
        headers = sign(
            self.sender, method="POST", path="/a%20b?q=1", body=b"x", nonce_ns=self.now,
            receiver_ss58=self.receiver.ss58_address,
        )
        with self.assertRaises(BadSignature):
            self._verify(headers, body=b"x", path="/a b?q=1")
