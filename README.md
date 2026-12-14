# btauthkit

A reference implementation and conformance tester for **Bittensor's `btauth/1`
hotkey-signed HTTP request protocol**. Validators and miners authenticate each
other over plain HTTP by proving that a request came from a specific hotkey,
was addressed to the right peer, covers exactly the bytes received, and is
recent.

The protocol is specified normatively in the Bittensor docs, with golden test
vectors:

- Spec: https://www.bittensor.com/docs/guides/signed-requests
- Golden test vectors: https://www.bittensor.com/docs/guides/signed-requests#golden-test-vectors

## What this is and is not

- **It implements the protocol layer**: the byte-exact eight-line signing
  payload, the six wire headers, the five-step verification order, replay
  protection, and an SS58 encoder/decoder for 32-byte hotkeys.
- **It delegates every signature to a vetted backend.** No signature math is
  hand-rolled in this repository. ed25519 uses `cryptography` (RFC 8032);
  sr25519 uses `py-sr25519-bindings`, the maintained Python binding of the
  `schnorrkel` crate the Substrate and Bittensor ecosystems use, with the
  required `b"substrate"` signing context. The Ed25519 small-order public keys
  are rejected before verification.
- **It is "small dependencies", not "zero dependencies".** The two runtime
  dependencies are the two signature backends. Everything else is the Python
  standard library.
- **A TypeScript reference lives in `typescript/`** and passes the same JSON
  vectors, proving the protocol is buildable outside the Python SDK.

## Install

Python 3.10 or newer. The package is **not on PyPI**; install it from the
repository:

```bash
git clone https://github.com/ralphcoins/btauthkit && cd btauthkit
uv venv && source .venv/bin/activate
uv pip install -e '.[test]'
```

or, without cloning, `uv pip install "btauthkit @ git+https://github.com/ralphcoins/btauthkit"`.

`uv.lock` is committed: it pins the exact dependency versions the test suite was
run against (the two signature backends, plus `fastapi` and `httpx` for the
`test` extra). `uv sync --extra test` installs that resolution, and `uv lock
--check` reports it in sync with `pyproject.toml`; `uv pip install -e '.[test]'`
resolves fresh versions instead.

The two dependencies ship prebuilt wheels for Linux aarch64 and x86_64, so no
Rust toolchain or compilation is needed.

## Quick start

```python
import btauthkit

# Throwaway keys for a local demo. Never use real hotkeys outside their subnet.
miner = btauthkit.Keypair.generate(btauthkit.CRYPTO_SR25519)
validator = btauthkit.Keypair.generate(btauthkit.CRYPTO_SR25519)

body = b'{"prompt": "hello"}'
headers = btauthkit.sign(
    validator,
    method="POST",
    path="/generate",
    body=body,
    receiver_ss58=miner.ss58_address,
)

caller = btauthkit.verify(
    headers,
    body,
    method="POST",
    path="/generate",
    self_hotkey_ss58=miner.ss58_address,
    expected_crypto_type=btauthkit.CRYPTO_SR25519,
)
print(caller.hotkey_ss58)   # the authenticated sender
```

`verify` raises an `AuthError` subclass on failure — and only an `AuthError`,
never a bare `ValueError`/`IndexError`/`OverflowError`, so a framework that
catches `AuthError` and maps it to 401 cannot turn a malformed request into a
500:

| Error | Meaning |
| --- | --- |
| `MalformedAuth` | A required header is missing, unparseable, or conflicts with the scheme |
| `WrongReceiver` | The request is addressed to a different hotkey, or is unbound |
| `StaleRequest` | The nonce is outside the freshness window |
| `ReplayedRequest` | The `(hotkey, nonce)` pair was already accepted |
| `BadSignature` | The signature fails, the key is rejected, or no trusted scheme is known |
| `NotAuthorized` | The caller proved its identity, but the server's policy refused it (403) |

## Verify it works

From the repository root:

```bash
python -m unittest discover -s tests -v       # the test suite (80 tests)
python -m btauthkit.conformance               # 36 checks, self-contained
python examples/miner_validator/demo.py       # signed request + live probe, one process
python examples/testnet_flow/demo.py          # real testnet metagraph -> policy -> gateway
btauthkit probe <url> --receiver <ss58>       # probe YOUR running miner/validator
```

Two optional extras need `pip install -e '.[test]'`: the FastAPI dependency
tests and anything that imports `btauthkit.frameworks`.

The offline conformance run checks the official golden vectors, SS58
round-trips, and a 32-case adversarial matrix (tampered method/path/body,
flipped and random signatures, random public keys, the Ed25519 identity-key
forgery, oversized nonces/hotkeys/bodies, wrong receiver, stale/future nonce,
replay, missing/conflicting/unknown headers, and more).

The probe signs the matrix with a throwaway hotkey and sends each case to a
live endpoint: the valid case must be accepted, every tampered case rejected.
Your server must trust the probe's sender hotkey and you must pass the server's
own hotkey as `--receiver`. The negative results are meaningful only if the
valid request succeeds; 500 and 501 responses are failures, not rejections.
For a standalone local example, generate a throwaway 32-byte hex seed outside
the repository. Start `python examples/miner_validator/miner.py --exit-after 60
--validator-seed "$SEED"`, then run `btauthkit probe http://127.0.0.1:8091
--receiver <printed-miner-hotkey> --sender-seed "$SEED"` in another terminal.
Never use a real wallet key. The one-process demo requires no setup.

The TypeScript reference is tested against the same vectors:

```bash
cd typescript && npm install && npm test      # 5 tests, same golden + adversarial JSON
```

## Checkpoint #2 prototype: a testnet metagraph flow

Authentication answers *who* is calling. A miner also has to answer *whether*
to serve them, and the old way to do it — the Axon `blacklist_fn`, a metagraph
lookup for stake and a validator permit — is what the checkpoint #2 prototype
implements, without dragging in the Bittensor SDK or a Substrate client.

`btauthkit.subnet` reads the metagraph from the public Subtensor JSON-RPC
endpoints, decodes the returned SCALE payload itself, and turns the result into
a callable policy:

```python
from btauthkit import MetagraphPolicy, Snapshot, verify

snapshot = Snapshot.load("data/testnet-netuid-1.json")   # real capture; relative -> repo data/
policy = MetagraphPolicy(snapshot, require_validator_permit=True, min_stake_tao=100.0)

decision = policy("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
decision.allowed, decision.reason      # True, 'allowed'

caller = verify(
    headers, body,
    method="POST", path="/generate",
    self_hotkey_ss58=miner_hotkey,
    expected_crypto_type="sr25519",
    policy=policy,                     # raises NotAuthorized(reason=...) on refusal
)
```

The reason codes are `allowed`, `not_registered`, `no_validator_permit` and
`stake_below_floor`; `gateway.build_server` maps a refusal to `403` with the
code in the body and a failed signature to `401`. A relative path given to
`Snapshot.load` or `Snapshot.save` (or to the demo's and gateway's `--snapshot`)
resolves against the repository's `data/` directory, not the process's working
directory, so the snippet above runs from anywhere; pass an absolute path for a
file kept elsewhere. `Snapshot.load` also re-decodes the payload the file
carries and rejects the file if the stored subnet fields or neurons disagree
with it, so editing a stake or a permit in the JSON fails loudly instead of
changing a policy decision. Fetch a live snapshot with
`btauthkit.fetch_metagraph(1, "test")`; it reads a header, the canonical hash of
that block, the metagraph, and two `neuronInfo_getNeuronLite` records, all
pinned to the same block and all read-only.

### Run the flow

```bash
python examples/testnet_flow/demo.py                 # committed snapshot, no network
python examples/testnet_flow/demo.py --refresh       # fetch a live metagraph first
python -m btauthkit.gateway --netuid 1 --port 8092 --exit-after 30
```

The demo is one process that exits by itself. It prints the chain facts it uses
(network, netuid, block, neuron count, the two cross-checks), decides three real
neurons, starts the gateway, then runs four groups of requests:

| Case | Expected result |
| --- | --- |
| throwaway hotkey that is not registered on the subnet | `403`, reason `not_registered` |
| throwaway hotkey listed in the policy's `allow_hotkeys` **test overlay** | `200`, reason `allowed`, detail `source: test_overlay` |
| request body swapped after signing | `401` |
| the whole `btauthkit probe` adversarial matrix | 17 of 17 as expected |

and ends with one machine-readable line:

```
SUMMARY checkpoint2 subnet=test:1 block=8658061 neurons=256 real_decisions=3 policy_cases=3/3 probe_cases=17/17 overlay_hotkeys=1 exit=ok
```

The exit status is 0 only if every case behaved as expected.

### What is real and what is a fixture

- **Real:** the testnet metagraph in `data/testnet-netuid-1.json` — 256 neurons,
  their hotkeys, coldkeys, stake, validator permits and axon endpoints, decoded from the RPC
  payload and stored with that payload so it can be re-decoded. Two uids were
  re-read from `neuronInfo_getNeuronLite` at the same block hash and matched
  field by field; those payloads are in the file too, so the check reruns
  offline.
- **Real:** every policy decision in the demo and every status code the gateway
  returns for a real hotkey, a stranger, a tampered body and the probe matrix.
- **Fixture, and labelled as one in the output:** the single hotkey in the
  policy's `allow_hotkeys` overlay. It exists only so the demo can show an
  accepted request from a key whose private half we hold. No allow-list is read
  from the chain, and a production gateway leaves `allow_hotkeys` empty.
- **Not done:** nothing in this flow signs a transaction, touches a wallet or
  spends funds. The only keys involved are throwaway ones generated in-process.

### How the payload is decoded, and how that is proven

`subnetInfo_getMetagraph` returns the SCALE encoding of the pallet's
`Metagraph<AccountId>` struct prefixed by one `0x01` format byte. The decoder
follows that struct's field order and is verified rather than assumed:

- the parse must consume the payload exactly — trailing or missing bytes are an
  error, not a rounding of the layout;
- every per-UID vector must match the struct's own `num_uids`, hotkeys must be
  unique, and every hotkey and coldkey must round-trip through SS58;
- axon endpoints must be a real IPv4/IPv6 address with a usable port, never the
  unspecified or broadcast address;
- `fetch_metagraph` compares at least two uids against `neuronInfo_getNeuronLite`
  at the same block hash and aborts the whole capture on any disagreement.

The runtime this snapshot came from returns `pruning_score`, `trust` and `rank`
as empty vectors; those fields are omitted from the decoded neurons instead of
being reported as zero.

`stake_tao` is the metagraph's `total_stake` in TAO. The neuron RPC's stake is a
different quantity — the hotkey's alpha stake entry — and for a neuron that also
holds TAO stake the two disagree. At block 8658061, uid 77 reads 1131305315607059
rao in the metagraph and 1108151324611541 in `neuronInfo_getNeuronLite`, 2.1%
apart; uid 255, which holds no TAO stake, agrees exactly. That is why the
cross-check compares identity fields (hotkey, coldkey, uid, activity, permit,
emission, last update, axon endpoint) and leaves stake out rather than inventing
a tolerance that could hide a real decoding error; each cross-check entry in the
snapshot records both figures.

## The wire format, in brief

A signed request carries these headers (names case-insensitive, values exact):

| Header | Value |
| --- | --- |
| `X-Bittensor-Version` | `1` |
| `X-Bittensor-Hotkey` | sender hotkey, SS58 |
| `X-Bittensor-Receiver` | receiver hotkey, SS58 (optional) |
| `X-Bittensor-Nonce` | unix time in nanoseconds, decimal string |
| `X-Bittensor-Crypto` | `ed25519` (omitted entirely for sr25519) |
| `X-Bittensor-Signature` | `0x` + lowercase hex |

The signature covers exactly eight lines joined by `\n` (no trailing newline):
`btauth/1`, the scheme, the uppercase method, the percent-encoded request
target, the lowercase-hex SHA-256 of the raw body, the nonce, the sender SS58,
and the receiver SS58 (or `-` when unbound).

Verification order, as specified:

1. **Shape** — required headers present and parseable; version `1`; scheme
   matches the trusted scheme for the claimed sender.
2. **Receiver** — the receiver header equals this hotkey; unbound requests are
   rejected unless `require_receiver=False`.
3. **Freshness** — the nonce is within `max_age` seconds in the past
   (default 10) and `allowed_skew` in the future (default 2).
4. **Signature** — rebuild the payload from the received values, decode the
   sender's SS58, reject small-order Ed25519 keys, and verify under the trusted
   scheme only, never a fallback.
5. **Replay** — the `(hotkey, nonce)` pair must not have been accepted before.

## API

- `btauthkit.sign(key, *, method, path, body=b"", receiver_ss58=None, nonce_ns=None)` → headers dict.
- `btauthkit.verify(headers, body, *, method, path, self_hotkey_ss58, expected_crypto_type=None, max_age=10.0, allowed_skew=2.0, require_receiver=True, nonce_store=None, max_body_bytes=10MiB, policy=None)` → `Caller` (with `hotkey_ss58`, `nonce_ns`, `crypto_type`, and the policy's `decision` when one ran). A refusing policy raises `NotAuthorized`.
- `btauthkit.build_payload(*, scheme, method, path, body, nonce_ns, sender_ss58, receiver_ss58)` — the exact signed bytes, exposed for porters to pin.
- `btauthkit.configure_verifier(hotkey_ss58, trusted_sender_schemes)` / `clear_verifier(hotkey_ss58)`.
- `btauthkit.Keypair.generate` / `from_seed`; `btauthkit.InMemoryNonceStore`; `ss58_encode`/`ss58_decode`.
- `btauthkit.frameworks.fastapi_auth(..., policy=None)` — a FastAPI dependency; 401 for a failed proof, 403 for a policy refusal (needs `fastapi`).
- `btauthkit.frameworks.HotkeyAuth(...)` — an `httpx.Auth` (needs `httpx`).
- `btauthkit.probe_url(url, receiver, ...)` — the live probe used by the CLI.
- `btauthkit.subnet.fetch_metagraph(netuid, network="test")` → `Snapshot`;
  `Snapshot.save`/`Snapshot.load` (load re-decodes the stored payload and
  compares it); `decode_metagraph(raw_scale)` → `list[Neuron]`.
- `btauthkit.subnet.MetagraphPolicy(snapshot, *, require_validator_permit=True, min_stake_tao=0.0, allow_hotkeys=())`
  → callable `hotkey_ss58` → `Decision(allowed, reason, detail)`.
- `btauthkit.gateway.build_server(miner_key, policy, *, handler=None, port=0,
  request_timeout=10.0)` — a `ThreadingHTTPServer`; a body that misses the
  request deadline gets `408` instead of holding a handler thread.
  `python -m btauthkit.gateway` runs it with `--exit-after`.

A multi-process server should back the `NonceStore` interface with shared
storage; Redis `SET key NX EX ttl` is exactly the required shape, keyed on a
stable encoding of `(hotkey, nonce)`.

Python verification defaults to a 10 MiB body limit; configure `max_body_bytes`
for your subnet and enforce the limit before buffering input at your HTTP server.
The TypeScript reference also limits bodies to 10 MiB.

## Cross-language conformance

`src/btauthkit/vectors/` carries the portable anchors:

- `golden.json` — the docs' pinned ed25519 signature, plus an sr25519
  signature. (The docs publish **no** sr25519 signature: sr25519 signing is
  randomized, so this vector's sr25519 signature was generated with
  `@polkadot/util-crypto` and verified both directions against
  `py-sr25519-bindings`.)
- `adversarial.json` — 22 pre-signed cases (request, method, path, body,
  headers, expected error class) any language can feed to its local verifier
  with the documented `reference_now_ns`.

When porting, mind the traps the spec itself calls out: sr25519 verification
**must** use the substrate signing context (`b"substrate"`); the nanosecond
nonce exceeds `Number.MAX_SAFE_INTEGER` in JavaScript (keep it a `BigInt`);
hash the raw received bytes before any parsing; rebuild the percent-encoded
request target from the wire form.

## Limitations

- **Hashed keys** (`X-Bittensor-Crypto: hashed` / `hashed-ed25519`) are not
  implemented. The SDK's verifier itself makes no chain call; chain access
  exists only in `prepare_signer` on the signing side. The honest reason here
  is simply that hashed-key verification is not implemented, not that it
  requires chain state. Ordinary sr25519 and ed25519 hotkeys are fully
  supported; ML-DSA and Falcon keys are unsupported, matching the SDK.
- The API is a small standalone library, not a drop-in clone of
  `bittensor.http_auth`. Error classes follow the SDK where the spec is
  ambiguous; the crypto-type values are strings (`"sr25519"`, `"ed25519"`)
  rather than the SDK's integers.
- The metagraph decoder is tied to the `Metagraph` SCALE layout of the runtime
  it was written against (Substrate `specVersion` 502). It fails loudly rather
  than guessing: a layout change, an unset subnet identity or an unconsumed
  trailing byte raises `MetagraphDecodeError`. `pruning_score`, `trust` and
  `rank` come back empty on that runtime and are omitted, and the metagraph's
  stake vectors are a different quantity from the neuron RPC's stake — see the
  checkpoint #2 section for the measured difference.
- A snapshot is a point-in-time read. A hotkey that deregisters after a capture
  still looks registered until you refresh, so production deployments need a
  refresh schedule and a policy that fails closed on a stale file.

## How this differs from existing tools

The Track 2 gallery is crowded with chain observability and incentive
simulation. The entry **assay** also ships btauth/1 golden-vector conformance
as a small part of a much larger tool. Among the Track 2 gallery entries this
project's author inspected on 2026-12-03 and 2026-12-05 — TaoPulse, SubnetLens,
Score Nest, TaoScope Studio, SubnetScout, Subnet Sentinel, assay, SubtensorGuard,
simnet, SubnetScope, SubtensorDiff and Subnet Pulse — no other entry is a full
sign/verify implementation of the signed-request layer; assay is the nearest,
and it checks the golden vectors rather than serving a signed request. Those
twelve entries were checked as of those two dates, the gallery may have changed
since, and the comparison is easy to redo on the gallery page.

What this repository adds on that layer: a live probe that sends signed and
tampered requests at an endpoint you control, portable adversarial vectors any
language can consume, FastAPI and httpx glue, and a TypeScript reference that
passes the same vectors.

## Security notes

- Never copy `X-Bittensor-Crypto` into `expected_crypto_type`: the header is
  attacker-controlled, and a bare SS58 address does not encode its scheme.
- The replay store is consulted only after the signature verifies, so
  unauthenticated traffic cannot poison it.
- Authentication and authorization are different decisions. `verify` proves who
  the caller is; `MetagraphPolicy` decides whether to serve them from a metagraph
  snapshot. Keep the snapshot's age in mind: a hotkey that deregisters after the
  capture still looks registered, so refresh on a schedule in production.
- `MetagraphPolicy(allow_hotkeys=...)` is a test overlay. It admits hotkeys that
  are not on the subnet and says so in every decision it produces; leave it empty
  in anything real.

## Credits and license

- Bittensor signed-request specification and golden test vectors:
  https://www.bittensor.com/docs/guides/signed-requests
- `cryptography` (ed25519): https://github.com/pyca/cryptography (Apache-2.0/BSD)
- `py-sr25519-bindings` (sr25519/schnorrkel): https://github.com/polkascan/py-sr25519-bindings (Apache-2.0)
- TypeScript reference uses `@polkadot/util-crypto` (Apache-2.0) and `@polkadot/util`.

MIT license, see `LICENSE`.
