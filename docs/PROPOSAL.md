# btauthkit — Checkpoint #2

**Track 2: Bittensor Developer Tools & Infrastructure**

## Proposed solution

Subnet developers need to authenticate miner and validator HTTP requests without reimplementing a security-sensitive protocol by hand. btauthkit is a dependency-light Python reference implementation and conformance tester for Bittensor's `btauth/1` hotkey-signed request protocol. It includes portable test vectors, a TypeScript reference, framework integrations, and a probe for endpoints the developer controls. Checkpoint #2 adds the other half of a real miner's request path: a read-only metagraph reader and a call policy, so a server can decide not only who is calling but whether that caller belongs on the subnet.

## Technical architecture

The Python library provides `sign()` and `verify()`, SS58 encoding and decoding, and an in-memory replay store. It constructs the eight-line signed payload and applies the documented verification order: shape, receiver, freshness, signature, then replay. Signature operations use `cryptography` for ed25519 and `py-sr25519-bindings` for sr25519; the project does not implement signature mathematics itself. The TypeScript reference uses BigInt nonces and consumes the same portable JSON vectors. A conformance runner and local miner–validator example exercise the protocol; the probe sends signed and tampered requests to an endpoint under the developer's control.

## Checkpoint #2: what now runs

The prototype reads a real Bittensor testnet metagraph over the public Subtensor JSON-RPC endpoints and decodes the returned SCALE payload itself, without the Bittensor SDK, torch, or a Substrate client. The decoder follows the pallet's `Metagraph` struct and is verified rather than assumed: the parse must consume the payload exactly, per-UID vector lengths must match the struct's own `num_uids`, hotkeys must be unique and every hotkey and coldkey must round-trip through SS58, axon endpoints must be plausible, and two uids are re-read from `neuronInfo_getNeuronLite` at the same block hash and compared field by field. A capture that fails any of those checks raises instead of returning numbers that look reasonable.

`MetagraphPolicy` turns a capture into a callable decision — `allowed`, `not_registered`, `no_validator_permit`, `stake_below_floor` — and `verify()` gained an optional `policy` hook that runs after the signature and replay checks and raises `NotAuthorized` when the policy refuses. The FastAPI dependency maps that refusal to HTTP 403. A stdlib gateway (`btauthkit.gateway`) puts both together: it authenticates the signed request, applies the policy, answers 200 with the caller and the policy's reason, 403 with the reason code, 401 for a failed proof, 408 when a body misses a bounded request deadline, and never returns 500 on attacker input.

The end-to-end example (`examples/testnet_flow/demo.py`) runs one process that exits by itself: it loads a committed testnet snapshot, prints the chain facts it uses, decides three real neurons, starts the gateway, and then runs a stranger's request (403 `not_registered`), a request admitted only through a clearly labelled test overlay (200), a tampered request (401), and the full 17-case adversarial probe against the same gateway. It prints a machine-readable summary line and exits non-zero if any case misbehaves. Everything is read-only: no transaction is built, no wallet exists, and the only keys are throwaway ones generated in-process.

## Bittensor integration plan

The implementation follows the [Bittensor signed-request specification](https://www.bittensor.com/docs/guides/signed-requests) and its golden vectors, including the sr25519 substrate context and byte-exact request target. FastAPI and httpx adapters demonstrate how Python services can use the verifier and signer. The metagraph reader in `btauthkit.subnet` is the same read a miner performs for its blacklist decision, exposed as a reusable policy instead of buried in server code. Developers can adopt the vectors in other language implementations, gate their own endpoints with the gateway or the policy hook, and run the probe against their own miner or validator. Hashed-key verification is not implemented, and production multi-process servers need a shared replay store and a scheduled refresh of their metagraph snapshot; see the README for limitations and security guidance.

## Initial roadmap

- **Checkpoint #1:** Present the problem, architecture and integration approach in this proposal. Delivered.
- **Checkpoint #2:** A working prototype against real testnet data. As of 2026-12-14 the repository contains the SCALE metagraph reader with its independent cross-checks, the metagraph-backed policy, the policy hook in `verify`, the stdlib gateway, the end-to-end demonstration over a committed testnet capture, and the test suite that covers them. This describes the code in the repository at that date; the checkpoint package is submitted separately and the public repository is updated when it is.
- **Through January 12, 2027:** Iterate on testing and documentation, and prepare the final project submission, demonstration and written pitch. These are planned activities, not claims of future results.

The Bittensor specification and golden vectors are credited in the README.
