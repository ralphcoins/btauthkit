# btauthkit — Checkpoint #1

**Track 2: Bittensor Developer Tools & Infrastructure**

## Proposed solution

Subnet developers need to authenticate miner and validator HTTP requests without reimplementing a security-sensitive protocol by hand. btauthkit is a dependency-light Python reference implementation and conformance tester for Bittensor's `btauth/1` hotkey-signed request protocol. It includes portable test vectors, a TypeScript reference, framework integrations, and a probe for endpoints the developer controls.

## Technical architecture

The Python library provides `sign()` and `verify()`, SS58 encoding and decoding, and an in-memory replay store. It constructs the eight-line signed payload and applies the documented verification order: shape, receiver, freshness, signature, then replay. Signature operations use `cryptography` for ed25519 and `py-sr25519-bindings` for sr25519; the project does not implement signature mathematics itself. The TypeScript reference uses BigInt nonces and consumes the same portable JSON vectors. A conformance runner and local miner–validator example exercise the protocol; the probe sends signed and tampered requests to an endpoint under the developer's control.

## Bittensor integration plan

The implementation follows the [Bittensor signed-request specification](https://www.bittensor.com/docs/guides/signed-requests) and its golden vectors, including the sr25519 substrate context and byte-exact request target. FastAPI and httpx adapters demonstrate how Python services can use the verifier and signer. Developers can adopt the vectors in other language implementations and run the probe against their own miner or validator. Hashed-key verification is not implemented, and production multi-process servers need a shared replay store; see the README for limitations and security guidance.

## Initial roadmap

- **Checkpoint #1:** Present the problem, architecture and integration approach in this proposal.
- **Through December:** Continue testing the existing reference implementations, vectors and local probe; prepare a working prototype and documentation for checkpoint #2.
- **Through January 12, 2027:** Iterate on testing and documentation, and prepare the final project submission, demonstration and written pitch. These are planned activities, not claims of future results.

Built by AI coding agents (Capy) under a human owner's direction. The Bittensor specification and golden vectors are credited in the README.
