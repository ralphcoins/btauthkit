import http.client
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from btauthkit import (
    AuthError,
    CRYPTO_SR25519,
    InMemoryNonceStore,
    Keypair,
    NotAuthorized,
    sign,
)
from btauthkit.gateway import build_server
from btauthkit.subnet import MetagraphPolicy, Snapshot
from btauthkit import verify

SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "testnet-netuid-1.json"
PATH = "/generate"


def post(url, key, body, *, sign_body=None, receiver=None, method="POST", path=PATH, extra_headers=None):
    headers = sign(
        key,
        method=method,
        path=path,
        body=body if sign_body is None else sign_body,
        receiver_ss58=receiver,
    )
    if extra_headers:
        headers.update(extra_headers)
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


class GatewayCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = Snapshot.load(SNAPSHOT)
        cls.miner = Keypair.generate(CRYPTO_SR25519)
        cls.allowed = next(n for n in cls.snapshot.neurons if n.validator_permit)
        # The policy under test has no permit or stake requirement: this class is
        # about the gateway, not about thresholds.
        cls.policy = MetagraphPolicy(
            cls.snapshot, require_validator_permit=False, min_stake_tao=0.0
        )
        cls.server = build_server(
            cls.miner,
            cls.policy,
            port=0,
            handler=lambda caller, body: {"body_bytes": len(body)},
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.url = cls.origin + PATH

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.server_close()

    def test_signed_request_from_a_hotkey_off_the_subnet_is_refused(self):
        # The signature is valid; the hotkey simply is not on netuid 1. This is
        # the 403 the gateway exists to produce.
        stranger = Keypair.generate(CRYPTO_SR25519)
        status, payload = post(
            self.url, stranger, b'{"prompt": "hi"}', receiver=self.miner.ss58_address
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], "not_registered")

    def test_unregistered_caller_is_refused_with_a_reason_code(self):
        stranger = Keypair.generate(CRYPTO_SR25519)
        status, payload = post(
            self.url, stranger, b'{"prompt": "hi"}', receiver=self.miner.ss58_address
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["reason"], "not_registered")
        self.assertEqual(payload["detail"]["netuid"], self.snapshot.netuid)
        self.assertIn("not authorized", payload["error"])

    def test_tampered_body_is_rejected(self):
        stranger = Keypair.generate(CRYPTO_SR25519)
        status, payload = post(
            self.url,
            stranger,
            b'{"prompt": "goodbye"}',
            sign_body=b'{"prompt": "hi"}',
            receiver=self.miner.ss58_address,
        )
        self.assertEqual(status, 401)
        self.assertIn("signature", payload["error"])

    def test_malformed_requests_never_produce_500(self):
        stranger = Keypair.generate(CRYPTO_SR25519)
        headers = sign(
            stranger,
            method="POST",
            path=PATH,
            body=b"x",
            receiver_ss58=self.miner.ss58_address,
        )
        hostile = [
            {},
            {"X-Bittensor-Version": "1"},
            {"X-Bittensor-Version": "1", "X-Bittensor-Hotkey": "", "X-Bittensor-Nonce": "1"},
            {"X-Bittensor-Version": "1", "X-Bittensor-Hotkey": "nope", "X-Bittensor-Nonce": "1"},
            dict(headers, **{"X-Bittensor-Nonce": "abc"}),
            dict(headers, **{"X-Bittensor-Signature": "0x" + "00" * 64}),
            dict(headers, **{"X-Bittensor-Crypto": "hashed"}),
            dict(headers, **{"X-Bittensor-Receiver": "5FakeReceiverAddressThatIsNotValid"}),
            dict(headers, **{"X-Bittensor-Nonce": "9" * 500}),
        ]
        for case in hostile:
            request = urllib.request.Request(
                self.url, data=b"x", headers=case, method="POST"
            )
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    status = response.status
            except urllib.error.HTTPError as exc:
                status = exc.code
            self.assertLess(status, 500, msg=f"headers {case} produced {status}")
            self.assertIn(status, (400, 401, 403), msg=f"headers {case} produced {status}")

    def test_garbage_raw_request_line_and_headers(self):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=5
        )
        connection.putrequest("POST", PATH)
        connection.putheader("X-Bittensor-Version", "1")
        connection.putheader("X-Bittensor-Nonce", "\x01\x02binary")
        connection.putheader("Content-Length", "1")
        connection.endheaders(b"x")
        response = connection.getresponse()
        self.assertLess(response.status, 500)
        self.assertEqual(response.status, 401)
        connection.close()

    def test_bad_and_oversized_content_length(self):
        for declared, expected in (("abc", 400), ("-5", 400), (str(20 * 1024 * 1024), 413)):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_address[1], timeout=5
            )
            connection.putrequest("POST", PATH)
            connection.putheader("X-Bittensor-Version", "1")
            connection.putheader("Content-Length", declared)
            connection.endheaders()
            response = connection.getresponse()
            self.assertEqual(response.status, expected, msg=f"Content-Length {declared}")
            connection.close()

    def test_other_methods_are_answered_as_rejections(self):
        for method in ("GET", "DELETE"):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_address[1], timeout=5
            )
            connection.request(method, PATH)
            response = connection.getresponse()
            self.assertEqual(response.status, 401, msg=method)
            connection.close()

    def test_overlay_hotkey_is_served_and_says_why(self):
        overlay = Keypair.generate(CRYPTO_SR25519)
        policy = MetagraphPolicy(self.snapshot, require_validator_permit=False, allow_hotkeys=[overlay.ss58_address])
        server = build_server(self.miner, policy, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}{PATH}"
            status, payload = post(url, overlay, b'{"prompt": "hi"}', receiver=self.miner.ss58_address)
            self.assertEqual(status, 200)
            self.assertEqual(payload["caller"]["hotkey"], overlay.ss58_address)
            self.assertEqual(payload["policy"]["reason"], "allowed")
            self.assertEqual(payload["policy"]["detail"]["source"], "test_overlay")
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_handler_output_is_added_for_allowed_callers(self):
        overlay = Keypair.generate(CRYPTO_SR25519)
        policy = MetagraphPolicy(self.snapshot, require_validator_permit=False, allow_hotkeys=[overlay.ss58_address])
        server = build_server(
            self.miner, policy, port=0, handler=lambda caller, body: {"body_bytes": len(body)}
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}{PATH}"
            status, payload = post(url, overlay, b"hello", receiver=self.miner.ss58_address)
            self.assertEqual(status, 200)
            self.assertEqual(payload["result"], {"body_bytes": 5})
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_build_server_validates_its_arguments(self):
        with self.assertRaises(TypeError):
            build_server("not a key", self.policy)
        with self.assertRaises(TypeError):
            build_server(self.miner, "not a policy")
        with self.assertRaises(ValueError):
            build_server(self.miner, self.policy, expected_crypto_type="falcon")


class NotAuthorizedIsAnAuthError(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = Snapshot.load(SNAPSHOT)

    def test_exception_hierarchy_and_fields(self):
        self.assertTrue(issubclass(NotAuthorized, AuthError))
        error = NotAuthorized("stake_below_floor", {"stake_tao": 1.0})
        self.assertEqual(error.reason, "stake_below_floor")
        self.assertEqual(error.detail, {"stake_tao": 1.0})
        self.assertIn("stake_below_floor", str(error))

    def test_verify_raises_not_authorized_only_after_authentication(self):
        miner = Keypair.generate(CRYPTO_SR25519)
        stranger = Keypair.generate(CRYPTO_SR25519)
        policy = MetagraphPolicy(self.snapshot, require_validator_permit=False)
        body = b"{}"
        headers = sign(stranger, method="POST", path="/x", body=body, receiver_ss58=miner.ss58_address)
        with self.assertRaises(NotAuthorized) as caught:
            verify(
                headers,
                body,
                method="POST",
                path="/x",
                self_hotkey_ss58=miner.ss58_address,
                expected_crypto_type=CRYPTO_SR25519,
                policy=policy,
            )
        self.assertEqual(caught.exception.reason, "not_registered")

        # A bad signature is still a 401-class failure, not a policy refusal.
        tampered = dict(headers)
        tampered["X-Bittensor-Signature"] = "0x" + "00" * 64
        with self.assertRaises(AuthError) as caught:
            verify(
                tampered,
                body,
                method="POST",
                path="/x",
                self_hotkey_ss58=miner.ss58_address,
                expected_crypto_type=CRYPTO_SR25519,
                policy=policy,
            )
        self.assertNotIsInstance(caught.exception, NotAuthorized)

    def test_verify_without_a_policy_is_unchanged(self):
        miner = Keypair.generate(CRYPTO_SR25519)
        stranger = Keypair.generate(CRYPTO_SR25519)
        body = b"{}"
        headers = sign(stranger, method="POST", path="/x", body=body, receiver_ss58=miner.ss58_address)
        caller = verify(
            headers,
            body,
            method="POST",
            path="/x",
            self_hotkey_ss58=miner.ss58_address,
            expected_crypto_type=CRYPTO_SR25519,
        )
        self.assertEqual(caller.hotkey_ss58, stranger.ss58_address)
        self.assertIsNone(caller.decision)

    def test_policy_may_return_a_plain_bool(self):
        miner = Keypair.generate(CRYPTO_SR25519)
        stranger = Keypair.generate(CRYPTO_SR25519)
        body = b"{}"
        headers = sign(stranger, method="POST", path="/x", body=body, receiver_ss58=miner.ss58_address)
        self.assertTrue(
            verify(
                headers, body, method="POST", path="/x",
                self_hotkey_ss58=miner.ss58_address,
                expected_crypto_type=CRYPTO_SR25519, policy=lambda _hotkey: True,
                nonce_store=InMemoryNonceStore(),
            )
        )
        with self.assertRaises(NotAuthorized):
            verify(
                headers, body, method="POST", path="/x",
                self_hotkey_ss58=miner.ss58_address,
                expected_crypto_type=CRYPTO_SR25519, policy=lambda _hotkey: False,
                nonce_store=InMemoryNonceStore(),
            )


class GatewayWithABoolPolicy(unittest.TestCase):
    """A policy may return a plain bool; that must not turn a 200 into a 400."""

    def setUp(self):
        self.miner = Keypair.generate(CRYPTO_SR25519)
        self.server = build_server(self.miner, lambda _hotkey: True, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}{PATH}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def test_bool_policy_allows_the_request(self):
        sender = Keypair.generate(CRYPTO_SR25519)
        status, payload = post(
            self.url, sender, b'{"prompt": "hi"}', receiver=self.miner.ss58_address
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["policy"], {"allowed": True})
        self.assertEqual(payload["caller"]["hotkey"], sender.ss58_address)


class GatewayRequestTimeout(unittest.TestCase):
    """A stalled body must be dropped, not left holding a handler thread."""

    def test_stalled_body_is_answered_with_408(self):
        miner = Keypair.generate(CRYPTO_SR25519)
        server = build_server(miner, lambda _hotkey: True, port=0, request_timeout=0.2)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.create_connection(
                ("127.0.0.1", server.server_address[1]), timeout=5
            ) as connection:
                connection.sendall(
                    b"POST /generate HTTP/1.1\r\nHost: localhost\r\n"
                    b"Content-Length: 64\r\n\r\nstart"
                )
                deadline = time.monotonic() + 5
                data = b""
                while b"\r\n\r\n" not in data and time.monotonic() < deadline:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            self.assertTrue(data.startswith(b"HTTP/1.1 408"), msg=data[:120])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


if __name__ == "__main__":
    unittest.main()
