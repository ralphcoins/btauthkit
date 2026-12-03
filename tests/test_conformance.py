import unittest

from btauthkit.conformance import run_conformance


class TestConformance(unittest.TestCase):
    def test_all_conformance_checks_pass(self):
        results = run_conformance()
        failed = [r for r in results if not r["ok"]]
        self.assertEqual(
            failed,
            [],
            "conformance failures:\n"
            + "\n".join(f"{r['name']}: {r['detail']}" for r in failed),
        )
        self.assertGreaterEqual(len(results), 25)
