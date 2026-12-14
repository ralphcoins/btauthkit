# Committed chain data

`testnet-netuid-1.json` is a real metagraph capture from Bittensor's public
testnet (`https://test.finney.opentensor.ai`, network `test`, netuid 1). It is
read-only data: nothing in this repository signs or submits on that chain, and
no wallet is involved.

The file carries the facts a policy decision depends on — network, netuid,
block number and hash, subnet name/symbol/tempo, and per-neuron uid, hotkey,
coldkey, stake, validator permit, activity, axon endpoint, emission, dividends,
incentive, consensus, last update and registration block — plus the exact RPC
payload the neurons were decoded from and the two `neuronInfo_getNeuronLite`
payloads used to cross-check them. That makes every claim reproducible offline:
`Snapshot.load(...)` restores the capture, `decode_metagraph(snapshot.raw_scale)`
re-decodes it, and the cross-check entries can be re-decoded and compared again.

Refresh it with:

```bash
python examples/testnet_flow/demo.py --refresh --save data/testnet-netuid-1.json
```

The capture follows the pallet's `Metagraph` SCALE layout. Two things to know
when reading it: the runtime returns `pruning_score`, `trust` and `rank` as
empty vectors, so those fields are omitted rather than reported as zero, and
`stake_tao` is `total_stake` — the same figure the neuron RPC reports.
