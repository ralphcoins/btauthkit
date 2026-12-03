import unittest

from btauthkit import (
    CRYPTO_ED25519,
    CRYPTO_SR25519,
    Keypair,
    MalformedAuth,
    configure_verifier,
    clear_verifier,
    sign,
    verify,
)


class TestSignVerify(unittest.TestCase):
    def test_sr25519_round_trip(self):
        sender = Keypair.generate(CRYPTO_SR25519)
        receiver = Keypair.generate(CRYPTO_SR25519)
        headers = sign(
            sender,
            method="POST",
            path="/generate",
            body=b'{"x": 1}',
            receiver_ss58=receiver.ss58_address,
        )
        caller = verify(
            headers,
            b'{"x": 1}',
            method="POST",
            path="/generate",
            self_hotkey_ss58=receiver.ss58_address,
            expected_crypto_type=CRYPTO_SR25519,
        )
        self.assertEqual(caller.hotkey_ss58, sender.ss58_address)
        self.assertEqual(caller.crypto_type, CRYPTO_SR25519)

    def test_ed25519_round_trip(self):
        sender = Keypair.generate(CRYPTO_ED25519)
        receiver = Keypair.generate(CRYPTO_SR25519)
        headers = sign(
            sender,
            method="POST",
            path="/generate",
            body=b"{}",
            receiver_ss58=receiver.ss58_address,
        )
        self.assertEqual(headers["X-Bittensor-Crypto"], "ed25519")
        caller = verify(
            headers,
            b"{}",
            method="POST",
            path="/generate",
            self_hotkey_ss58=receiver.ss58_address,
            expected_crypto_type=CRYPTO_ED25519,
        )
        self.assertEqual(caller.hotkey_ss58, sender.ss58_address)

    def test_sr25519_omits_crypto_header(self):
        sender = Keypair.generate(CRYPTO_SR25519)
        headers = sign(sender, method="POST", path="/x")
        self.assertNotIn("X-Bittensor-Crypto", headers)

    def test_registry_lookup_and_clear(self):
        sender = Keypair.generate(CRYPTO_SR25519)
        receiver = Keypair.generate(CRYPTO_SR25519)
        configure_verifier(receiver.ss58_address, {sender.ss58_address: CRYPTO_SR25519})
        try:
            headers = sign(
                sender, method="POST", path="/x", receiver_ss58=receiver.ss58_address
            )
            caller = verify(
                headers,
                b"",
                method="POST",
                path="/x",
                self_hotkey_ss58=receiver.ss58_address,
            )
            self.assertEqual(caller.hotkey_ss58, sender.ss58_address)
        finally:
            clear_verifier(receiver.ss58_address)

    def test_keypair_seed_round_trip(self):
        import os

        seed = os.urandom(32)
        a = Keypair.from_seed(seed, CRYPTO_SR25519)
        b = Keypair.from_seed(seed, CRYPTO_SR25519)
        self.assertEqual(a.ss58_address, b.ss58_address)
        self.assertEqual(a.public_key, b.public_key)
