import contextlib
import importlib.util
import io
import unittest
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "examples" / "testnet_flow" / "demo.py"


def _load_demo():
    spec = importlib.util.spec_from_file_location("testnet_flow_demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestnetFlowDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo = _load_demo()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            cls.exit_code = cls.demo.run([])
        cls.output = buffer.getvalue()
        cls.summary = next(
            line for line in cls.output.splitlines() if line.startswith("SUMMARY checkpoint2")
        )

    def test_demo_exits_zero_and_prints_the_summary_line(self):
        self.assertEqual(self.exit_code, 0)
        self.assertIn("exit=ok", self.summary)
        self.assertIn("policy_cases=3/3", self.summary)
        self.assertIn("probe_cases=17/17", self.summary)
        self.assertIn("neurons=", self.summary)

    def test_demo_reports_real_chain_facts(self):
        from btauthkit.subnet import Snapshot

        snapshot = Snapshot.load(Path(__file__).resolve().parent.parent / "data" / "testnet-netuid-1.json")
        self.assertIn("network:       test", self.output)
        self.assertIn("netuid 1", self.output)
        self.assertIn(f"block:         {snapshot.block_number}", self.output)
        self.assertIn(f"{snapshot.neuron_count} neurons", self.output)
        self.assertIn("cross-check:   uid", self.output)
        self.assertNotIn("MISMATCH", self.output)

    def test_demo_shows_every_policy_reason(self):
        from btauthkit.subnet import Snapshot

        snapshot = Snapshot.load(Path(__file__).resolve().parent.parent / "data" / "testnet-netuid-1.json")
        self.assertIn("allowed=True reason=allowed", self.output)
        if any(not n.validator_permit for n in snapshot.neurons):
            self.assertIn("reason=no_validator_permit", self.output)
        permitted = [n.stake_tao for n in snapshot.neurons if n.validator_permit]
        if permitted and min(permitted) < 100.0:
            self.assertIn("reason=stake_below_floor", self.output)

    def test_demo_labels_the_overlay_as_a_fixture(self):
        self.assertIn("TEST FIXTURE, NOT CHAIN STATE", self.output)
        self.assertIn("overlay", self.output.lower())

    def test_demo_reports_the_three_gateway_cases_and_the_probe_matrix(self):
        self.assertIn("PASS  not-registered", self.output)
        self.assertIn("PASS  overlay-allowed", self.output)
        self.assertIn("PASS  tampered", self.output)
        self.assertIn("17/17 probe cases behaved as expected", self.output)

    def test_demo_leaves_nothing_running(self):
        self.assertIn("server stopped, nothing left running", self.output)


if __name__ == "__main__":
    unittest.main()
