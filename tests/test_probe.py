import unittest
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import patch

from btauthkit import Keypair
from btauthkit.probe import probe_url

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "miner_validator"))
from miner import build_server


class ProbeTests(unittest.TestCase):
    def test_server_errors_do_not_count_as_rejection(self):
        receiver = Keypair.generate().ss58_address
        with patch("btauthkit.probe._post", side_effect=[200] + [500] * 16):
            result = probe_url("http://127.0.0.1", receiver)
        self.assertTrue(result[0]["ok"])
        self.assertTrue(all(not case["ok"] for case in result[1:]))

    def test_replay_does_not_pass_if_valid_request_failed(self):
        receiver = Keypair.generate().ss58_address
        with patch("btauthkit.probe._post", return_value=401):
            result = probe_url("http://127.0.0.1", receiver)
        self.assertFalse(result[0]["ok"])
        self.assertFalse(result[1]["ok"])

    def test_cli_with_trusted_throwaway_seed(self):
        sender = Keypair.generate()
        receiver = Keypair.generate()
        server = build_server(receiver, sender.ss58_address)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "btauthkit.conformance", "probe",
                 f"http://127.0.0.1:{server.server_address[1]}/generate",
                 "--receiver", receiver.ss58_address, "--sender-seed", sender.seed.hex()],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("17/17 probe cases", result.stdout)
            self.assertIn(sender.ss58_address, result.stdout)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
