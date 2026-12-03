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

## Verify it works

From the repository root:

```bash
python -m unittest discover -s tests -v     # the test suite (37 tests)
python -m btauthkit.conformance              # 36 checks, self-contained
python examples/miner_validator/demo.py      # signed request + live probe, one process
btauthkit probe <url> --receiver <ss58>      # probe YOUR running miner/validator
```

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
- `btauthkit.verify(headers, body, *, method, path, self_hotkey_ss58, expected_crypto_type=None, max_age=10.0, allowed_skew=2.0, require_receiver=True, nonce_store=None, max_body_bytes=10MiB)` → `Caller` (with `hotkey_ss58`, `nonce_ns`, `crypto_type`).
- `btauthkit.build_payload(*, scheme, method, path, body, nonce_ns, sender_ss58, receiver_ss58)` — the exact signed bytes, exposed for porters to pin.
- `btauthkit.configure_verifier(hotkey_ss58, trusted_sender_schemes)` / `clear_verifier(hotkey_ss58)`.
- `btauthkit.Keypair.generate` / `from_seed`; `btauthkit.InMemoryNonceStore`; `ss58_encode`/`ss58_decode`.
- `btauthkit.frameworks.fastapi_auth(...)` — a FastAPI dependency (needs `fastapi`).
- `btauthkit.frameworks.HotkeyAuth(...)` — an `httpx.Auth` (needs `httpx`).
- `btauthkit.probe_url(url, receiver, ...)` — the live probe used by the CLI.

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

## How this differs from existing tools

The Track 2 gallery is crowded with chain observability and incentive
simulation. The entry **assay** also ships btauth/1 golden-vector conformance
as a small part of a much larger tool. btauthkit is the only entry that is a
full sign/verify implementation of the signed-request layer — with a live
probe, portable adversarial vectors, framework glue, and a second-language
reference.

## Security notes

- Never copy `X-Bittensor-Crypto` into `expected_crypto_type`: the header is
  attacker-controlled, and a bare SS58 address does not encode its scheme.
- The replay store is consulted only after the signature verifies, so
  unauthenticated traffic cannot poison it.
- The miner example's policy (which callers are welcome) is a placeholder; a
  real miner decides that from the metagraph, like the old Axon `blacklist_fn`.

## AI disclosure

This project was built by AI coding agents (Capy) under a human owner's
direction. The hackathon requires disclosure of pre-existing work (there is
none); this AI disclosure is stated on our own initiative, truthfully, in this
README and the submission form.

## Credits and license

- Bittensor signed-request specification and golden test vectors:
  https://www.bittensor.com/docs/guides/signed-requests
- `cryptography` (ed25519): https://github.com/pyca/cryptography (Apache-2.0/BSD)
- `py-sr25519-bindings` (sr25519/schnorrkel): https://github.com/polkascan/py-sr25519-bindings (Apache-2.0)
- TypeScript reference uses `@polkadot/util-crypto` (Apache-2.0) and `@polkadot/util`.

MIT license, see `LICENSE`.
