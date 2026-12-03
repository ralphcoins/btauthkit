import hashlib
import unittest

from btauthkit import body_hash, build_payload


class TestPayload(unittest.TestCase):
    def test_body_hash(self):
        body = b'{"prompt": "hello"}'
        self.assertEqual(
            body_hash(body),
            "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc",
        )

    def test_payload_is_eight_lines_no_trailing_newline(self):
        payload = build_payload(
            scheme="sr25519",
            method="POST",
            path="/generate?stream=false",
            body=b'{"prompt": "hello"}',
            nonce_ns=1752076800000000000,
            sender_ss58="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
            receiver_ss58="5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        )
        lines = payload.split(b"\n")
        self.assertEqual(len(lines), 8)
        self.assertFalse(payload.endswith(b"\n"))
        self.assertEqual(lines[0], b"btauth/1")
        self.assertEqual(lines[1], b"sr25519")
        self.assertEqual(lines[2], b"POST")
        self.assertEqual(
            lines[4],
            b"341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc",
        )

    def test_method_is_uppercased(self):
        payload = build_payload(
            scheme="sr25519", method="post", path="/a", body=b"", nonce_ns=1,
            sender_ss58="a", receiver_ss58=None,
        )
        self.assertEqual(payload.split(b"\n")[2], b"POST")

    def test_unbound_receiver_is_dash(self):
        payload = build_payload(
            scheme="sr25519", method="POST", path="/a", body=b"", nonce_ns=1,
            sender_ss58="a", receiver_ss58=None,
        )
        self.assertEqual(payload.split(b"\n")[7], b"-")
