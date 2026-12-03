import unittest

from btauthkit import ss58_decode, ss58_encode


class TestSS58(unittest.TestCase):
    KNOWN = [
        (
            "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        ),
        (
            "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee",
            "5FA9nQDVg267DEd8m1ZypXLBnvN7SFxYwV7ndqSYGiN9TTpu",
        ),
        (
            "8eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48",
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        ),
    ]

    def test_encode_known_addresses(self):
        for pk_hex, addr in self.KNOWN:
            self.assertEqual(ss58_encode(bytes.fromhex(pk_hex)), addr)

    def test_decode_known_addresses(self):
        for pk_hex, addr in self.KNOWN:
            prefix, account = ss58_decode(addr)
            self.assertEqual(prefix, 42)
            self.assertEqual(account.hex(), pk_hex)

    def test_round_trip_random(self):
        for _ in range(20):
            import os

            key = os.urandom(32)
            self.assertEqual(ss58_decode(ss58_encode(key)), (42, key))

    def test_checksum_rejected(self):
        addr = self.KNOWN[0][1]
        tampered = addr[:-1] + ("A" if addr[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            ss58_decode(tampered)
