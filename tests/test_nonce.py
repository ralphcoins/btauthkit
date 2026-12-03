import unittest

from btauthkit import InMemoryNonceStore


class TestNonceStore(unittest.TestCase):
    def test_first_accept_then_replay(self):
        store = InMemoryNonceStore()
        self.assertTrue(store.check_and_store("hotkey", 1))
        self.assertFalse(store.check_and_store("hotkey", 1))

    def test_distinct_pairs_are_independent(self):
        store = InMemoryNonceStore()
        self.assertTrue(store.check_and_store("hotkey", 1))
        self.assertTrue(store.check_and_store("hotkey", 2))
        self.assertTrue(store.check_and_store("other", 1))

    def test_expiry_is_amortized_constant(self):
        # With a very short retention, entries must expire and be reusable.
        store = InMemoryNonceStore(retention=0.01)
        self.assertTrue(store.check_and_store("hotkey", 1))
        import time

        time.sleep(0.02)
        self.assertTrue(store.check_and_store("hotkey", 1))
