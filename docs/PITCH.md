# btauthkit — go-to-market summary

**Track 2 — Developer Tools & Infrastructure.** A reference implementation and
conformance tester for Bittensor's `btauth/1` hotkey-signed HTTP request
protocol, with a second-language reference.

## The problem

Validators and miners talk to each other over plain HTTP; the chain only
stores where to find each other. Authentication is the `btauth/1` signed
request: proof that a request came from a specific hotkey, was addressed to
the right peer, covers exactly the bytes received, and is recent.

The protocol is specified normatively in the Bittensor docs, with golden test
vectors — but the only implementation ships inside the full `bittensor` Python
SDK. A subnet developer writing a miner or validator in another language, or
who wants a dependency-light Python stack, must reimplement signing and
verification by hand. The spec's own cross-language notes name the traps:
sr25519's `b"substrate"` signing context "produce[s] silent verification
failures" when missed, and the nanosecond nonce overflows
`Number.MAX_SAFE_INTEGER` in JavaScript. A one-byte mistake silently rejects
valid peers or accepts forgeries — the exact failure this protocol exists to
prevent.

## The solution

`btauthkit` implements the protocol layer — the eight-line signing payload,
the six wire headers, the five-step verification order, replay protection, and
small-order-key rejection — and delegates every signature to a vetted backend
(`cryptography` for ed25519, `py-sr25519-bindings`/schnorrkel for sr25519). It
ships:

1. A `pip install`-from-GitHub library: `sign()` on the client, `verify()` on
   the server, raising only `AuthError` on any attacker input.
2. An offline conformance run (36 checks) and a **live probe** —
   `btauthkit probe <url>` — that signs the adversarial matrix and checks a
   running miner/validator accepts the valid case and rejects every tampered
   one.
3. Portable JSON vectors (golden + 22 pre-signed adversarial cases) that any
   language can consume.
4. A **TypeScript reference** (`typescript/`) with BigInt nonces that passes
   the same vectors — proof the premise "any language" holds.
5. Tested framework glue: a FastAPI dependency and an `httpx.Auth`.

## Who needs it, and how they find it

The immediate users are **subnet developers** — anyone writing or forking a
miner or validator. Their onboarding path today is: install a heavy SDK, or
port the spec by hand and hope. `btauthkit` gives the Python-light path, a
conformance target for every other language, and a probe to run in CI.

The adoption story is integration, not advertising:

- A subnet repo drops `btauthkit probe` into CI so a transport regression fails
  the build.
- The portable vectors are the ground truth Go/Rust/TypeScript subnet repos
  test against.
- The FastAPI/httpx recipes in `btauthkit.frameworks` mirror the docs' own
  recipes, so a server wiring `verify` in has a working reference.

## Commercial path

This is infrastructure, so the honest path is **adoption first, monetization
modest**: the library is MIT and stays free. Value compounds if it becomes the
conformance standard subnet repos cite; adjacent paid opportunities (hosted
multi-process nonce stores, a conformance badge service) are downstream and
not required for the tool to be useful. Distribution is the repository and
the docs recipes (not PyPI yet).

## Why now

`btauth/1` is new in the SDK v11 era and still settling; the docs explicitly
invite cross-language implementations. The Track 2 gallery is crowded with
chain observability and incentive simulation; the entry **assay** also covers
the golden vectors as a small part of a larger tool. Among the twelve Track 2
entries read on 2026-12-03 and 2026-12-05, no other one is a full sign/verify
implementation of the signed-request layer.
