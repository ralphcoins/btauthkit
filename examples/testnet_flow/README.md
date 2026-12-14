# Testnet metagraph flow

The checkpoint #2 prototype in one process: a real Bittensor testnet metagraph
behind a `btauth/1` gateway.

- `demo.py` — loads the committed testnet snapshot (`data/testnet-netuid-1.json`),
  prints the chain facts it is about to use, decides three real neurons with
  `MetagraphPolicy`, starts the gateway from `btauthkit.gateway`, and then runs
  a stranger's request (403 `not_registered`), a request admitted only through
  the policy's `allow_hotkeys` test overlay (200), a tampered request (401), and
  the 17-case probe matrix. It prints one machine-readable `SUMMARY` line and
  stops the server, exiting 0 only if every case behaved as expected.

Run from the repository root:

```bash
python examples/testnet_flow/demo.py                 # committed snapshot, no network
python examples/testnet_flow/demo.py --refresh       # fetch a live metagraph first
python examples/testnet_flow/demo.py --refresh --save data/testnet-netuid-1.json
```

`--refresh` is read-only and pinned: it reads a header, the canonical hash of
that block, the metagraph at that hash, and two neuron records at the same
hash, then checks the two neurons against the metagraph elements. Nothing is
signed, submitted, or paid for.

The overlay entry is a **test fixture, not chain state**: it exists so the demo
can show an accepted request from a hotkey whose private half it holds. A
production gateway leaves `allow_hotkeys` empty, and every decision an overlay
produces carries `detail.source = "test_overlay"`.
