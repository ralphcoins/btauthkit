import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from btauthkit import CRYPTO_SR25519, Keypair, ss58_decode
from btauthkit.subnet import (
    DATA_DIR,
    RAO_PER_TAO,
    Decision,
    MetagraphDecodeError,
    MetagraphFacts,
    MetagraphPolicy,
    Neuron,
    Snapshot,
    compare_neuron,
    decode_metagraph,
    decode_metagraph_with_facts,
    decode_neuron_lite,
    snapshot_path,
)

SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "testnet-netuid-1.json"


class SnapshotFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = Snapshot.load(SNAPSHOT)

    def test_fixture_describes_a_real_subnet(self):
        snapshot = self.snapshot
        self.assertEqual(snapshot.network, "test")
        self.assertEqual(snapshot.netuid, 1)
        self.assertGreater(snapshot.block_number, 0)
        self.assertGreater(snapshot.neuron_count, 0)
        self.assertEqual(snapshot.facts.num_uids, snapshot.neuron_count)
        self.assertTrue(snapshot.facts.registration_allowed)
        self.assertTrue(snapshot.facts.name)

    def test_uids_are_contiguous_and_hotkeys_unique(self):
        neurons = self.snapshot.neurons
        self.assertEqual([neuron.uid for neuron in neurons], list(range(len(neurons))))
        hotkeys = [neuron.hotkey_ss58 for neuron in neurons]
        self.assertEqual(len(set(hotkeys)), len(hotkeys))

    def test_keys_are_32_byte_ss58_addresses(self):
        for neuron in self.snapshot.neurons:
            for address in (neuron.hotkey_ss58, neuron.coldkey_ss58):
                prefix, account = ss58_decode(address)
                self.assertEqual(prefix, 42)
                self.assertEqual(len(account), 32)

    def test_axons_are_plausible(self):
        with_axon = [neuron for neuron in self.snapshot.neurons if neuron.axon_ip]
        self.assertGreater(len(with_axon), 0)
        for neuron in with_axon:
            octets = [int(part) for part in neuron.axon_ip.split(".")] if neuron.axon_type == "ipv4" else []
            if octets:
                self.assertEqual(len(octets), 4)
                self.assertNotEqual(octets, [0, 0, 0, 0])
                self.assertNotEqual(octets, [255, 255, 255, 255])
                self.assertTrue(all(0 <= octet <= 255 for octet in octets))
            self.assertTrue(0 < neuron.axon_port <= 65535)
            self.assertIn(neuron.axon_type, ("ipv4", "ipv6"))
        empty = [neuron for neuron in self.snapshot.neurons if not neuron.axon_ip]
        self.assertTrue(all(neuron.axon_port is None for neuron in empty))

    def test_stakes_and_permits_are_internally_consistent(self):
        permitted = sum(1 for n in self.snapshot.neurons if n.validator_permit)
        self.assertGreater(permitted, 0)
        self.assertLessEqual(permitted, self.snapshot.neuron_count)
        for neuron in self.snapshot.neurons:
            self.assertGreaterEqual(neuron.stake_rao, 0)
            self.assertAlmostEqual(neuron.stake_tao, neuron.stake_rao / RAO_PER_TAO, places=6)

    def test_stored_payload_still_decodes_to_the_stored_neurons(self):
        facts, neurons = decode_metagraph_with_facts(self.snapshot.raw_scale)
        self.assertGreater(len(self.snapshot.raw_scale), 0)
        self.assertEqual(facts.netuid, self.snapshot.netuid)
        self.assertEqual(facts.block, self.snapshot.block_number)
        self.assertEqual(
            [neuron.as_dict() for neuron in neurons],
            [neuron.as_dict() for neuron in self.snapshot.neurons],
        )

    def test_crosscheck_payloads_still_match(self):
        self.assertGreaterEqual(len(self.snapshot.crosscheck), 2)
        for entry in self.snapshot.crosscheck:
            lite = decode_neuron_lite(base64.b64decode(entry["payload_b64"]))
            neuron = self.snapshot.neurons[entry["uid"]]
            self.assertEqual(compare_neuron(neuron, lite), [])
            self.assertTrue(entry["matched"])

    def test_snapshot_round_trips_through_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            self.snapshot.save(path)
            loaded = Snapshot.load(path)
        self.assertEqual(loaded.netuid, self.snapshot.netuid)
        self.assertEqual(loaded.block_number, self.snapshot.block_number)
        self.assertEqual(loaded.raw_scale, self.snapshot.raw_scale)
        self.assertEqual(loaded.facts, self.snapshot.facts)
        self.assertEqual(loaded.neurons, self.snapshot.neurons)

    def test_committed_fixture_stays_small_enough_to_commit(self):
        self.assertLess(SNAPSHOT.stat().st_size, 400 * 1024)

    def test_snapshot_path_resolves_against_the_data_directory(self):
        self.assertEqual(snapshot_path("s.json"), DATA_DIR / "s.json")
        self.assertEqual(snapshot_path("data/s.json"), DATA_DIR / "s.json")
        self.assertEqual(snapshot_path(Path("/tmp/s.json")), Path("/tmp/s.json"))

    def test_a_snapshot_whose_stored_field_was_edited_is_refused(self):
        data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        data["neurons"][0]["stake_rao"] += 1
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "edited.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(MetagraphDecodeError):
                Snapshot.load(path)

    def test_relative_path_loads_from_any_working_directory(self):
        original = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                for relative in ("testnet-netuid-1.json", "data/testnet-netuid-1.json"):
                    loaded = Snapshot.load(relative)
                    self.assertEqual(loaded.block_number, self.snapshot.block_number)
                    self.assertEqual(loaded.raw_scale, self.snapshot.raw_scale)
            finally:
                os.chdir(original)


class DecodeRejectsBadPayloads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = Snapshot.load(SNAPSHOT).raw_scale

    def test_missing_format_tag(self):
        with self.assertRaises(MetagraphDecodeError):
            decode_metagraph(b"\x02" + self.raw[1:])

    def test_truncated_payload(self):
        with self.assertRaises(MetagraphDecodeError):
            decode_metagraph(self.raw[: len(self.raw) // 2])

    def test_trailing_bytes(self):
        with self.assertRaises(MetagraphDecodeError):
            decode_metagraph(self.raw + b"\x00")

    def test_empty_and_non_bytes(self):
        for value in (b"", None, "not bytes"):
            with self.assertRaises(MetagraphDecodeError):
                decode_metagraph(value)

    def test_flipped_hotkey_byte_is_rejected(self):
        # A hotkey that no longer round-trips, or a duplicate, must fail rather
        # than silently produce two neurons with the same identity.
        mutated = bytearray(self.raw)
        hotkeys_offset = mutated.find(bytes.fromhex("3cba5f549c02"))
        self.assertGreater(hotkeys_offset, 0)
        mutated[hotkeys_offset:hotkeys_offset + 32] = mutated[hotkeys_offset + 32:hotkeys_offset + 64]
        with self.assertRaises(MetagraphDecodeError):
            decode_metagraph(bytes(mutated))


def _synthetic_snapshot(neurons):
    facts = MetagraphFacts(
        netuid=7,
        name="synthetic",
        symbol="SYN",
        block=1234,
        tempo=360,
        num_uids=len(neurons),
        max_uids=8,
        max_validators=4,
        registration_allowed=True,
        burn_tao=0.5,
    )
    return Snapshot(
        network="test",
        endpoint="https://test.finney.opentensor.ai",
        netuid=7,
        block_number=1234,
        block_hash=None,
        fetched_at="2026-01-01T00:00:00Z",
        facts=facts,
        neurons=tuple(neurons),
        raw_scale=b"\x00",
    )


def _neuron(uid, key, *, permit=True, stake_tao=1000.0):
    return Neuron(
        uid=uid,
        hotkey_ss58=key.ss58_address,
        coldkey_ss58=key.ss58_address,
        stake_rao=int(stake_tao * RAO_PER_TAO),
        alpha_stake_rao=int(stake_tao * RAO_PER_TAO),
        tao_stake_rao=0,
        validator_permit=permit,
        active=True,
        axon_ip="1.2.3.4",
        axon_port=8091,
        axon_type="ipv4",
        emission_rao=0,
    )


class PolicyDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = Snapshot.load(SNAPSHOT)
        cls.policy = MetagraphPolicy(cls.snapshot, require_validator_permit=True, min_stake_tao=100.0)

    def test_registered_validator_above_the_floor_is_allowed(self):
        neuron = max(
            (n for n in self.snapshot.neurons if n.validator_permit),
            key=lambda n: n.stake_rao,
        )
        decision = self.policy(neuron.hotkey_ss58)
        self.assertIsInstance(decision, Decision)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "allowed")
        self.assertEqual(decision.detail["uid"], neuron.uid)
        self.assertGreaterEqual(decision.detail["stake_tao"], 100.0)

    def test_unregistered_hotkey_is_refused(self):
        stranger = Keypair.generate(CRYPTO_SR25519)
        decision = self.policy(stranger.ss58_address)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "not_registered")
        self.assertEqual(decision.detail["netuid"], self.snapshot.netuid)

    def test_neuron_without_a_permit_is_refused(self):
        neuron = next(n for n in self.snapshot.neurons if not n.validator_permit)
        decision = self.policy(neuron.hotkey_ss58)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "no_validator_permit")
        relaxing = MetagraphPolicy(self.snapshot, require_validator_permit=False, min_stake_tao=0.0)
        self.assertTrue(relaxing(neuron.hotkey_ss58).allowed)

    def test_neuron_below_the_stake_floor_is_refused(self):
        neuron = min(
            (n for n in self.snapshot.neurons if n.validator_permit),
            key=lambda n: n.stake_rao,
        )
        self.assertLess(neuron.stake_tao, 100.0)
        decision = self.policy(neuron.hotkey_ss58)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "stake_below_floor")
        self.assertEqual(decision.detail["min_stake_tao"], 100.0)

    def test_allow_hotkeys_overlay_labels_itself(self):
        stranger = Keypair.generate(CRYPTO_SR25519)
        policy = MetagraphPolicy(self.snapshot, allow_hotkeys=[stranger.ss58_address])
        decision = policy(stranger.ss58_address)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "allowed")
        self.assertEqual(decision.detail["source"], "test_overlay")
        self.assertIn("not chain state", decision.detail["note"])
        self.assertFalse(self.policy(stranger.ss58_address).allowed)

    def test_synthetic_denials(self):
        keys = [Keypair.generate(CRYPTO_SR25519) for _ in range(3)]
        neurons = [
            _neuron(0, keys[0], permit=True, stake_tao=5000.0),
            _neuron(1, keys[1], permit=False, stake_tao=5000.0),
            _neuron(2, keys[2], permit=True, stake_tao=10.0),
        ]
        policy = MetagraphPolicy(_synthetic_snapshot(neurons), min_stake_tao=100.0)
        self.assertEqual(policy(keys[0].ss58_address).reason, "allowed")
        self.assertEqual(policy(keys[1].ss58_address).reason, "no_validator_permit")
        self.assertEqual(policy(keys[2].ss58_address).reason, "stake_below_floor")
        self.assertEqual(policy(Keypair.generate(CRYPTO_SR25519).ss58_address).reason, "not_registered")
        self.assertEqual(policy(keys[2].ss58_address).as_dict()["detail"]["stake_tao"], 10.0)

    def test_policy_arguments_are_validated(self):
        with self.assertRaises(ValueError):
            MetagraphPolicy(self.snapshot, min_stake_tao=-1)
        with self.assertRaises(ValueError):
            MetagraphPolicy(self.snapshot, allow_hotkeys=["not-an-address"])
        with self.assertRaises(TypeError):
            MetagraphPolicy("not a snapshot")

    def test_summary_mentions_the_chain_facts(self):
        summary = self.policy.summary()
        self.assertIn(f"netuid {self.snapshot.netuid}", summary)
        self.assertIn(f"block {self.snapshot.block_number}", summary)
        self.assertIn("min_stake_tao=100", summary)


if __name__ == "__main__":
    unittest.main()
