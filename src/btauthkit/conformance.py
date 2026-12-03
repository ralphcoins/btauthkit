"""Self-contained conformance runner and CLI entry point.

``python -m btauthkit.conformance`` (or the ``btauthkit`` console script)
runs every check in one process: the golden test vectors from the official
spec, the byte-exact payload construction, SS58 round-trips, and an
adversarial matrix that pins each of the five AuthError classes to the
mutation that must produce it — including malformed-input robustness and the
ed25519 small-order forgery.
"""

import json
import sys
from pathlib import Path

from . import (
    BadSignature,
    CRYPTO_ED25519,
    CRYPTO_SR25519,
    InMemoryNonceStore,
    Keypair,
    MalformedAuth,
    ReplayedRequest,
    StaleRequest,
    WrongReceiver,
    clear_verifier,
    configure_verifier,
    sign,
    ss58_decode,
    ss58_encode,
    verify,
)
from ._crypto import verify as raw_verify
from ._payload import body_hash, build_payload

_VECTORS = Path(__file__).parent / "vectors" / "golden.json"

_METHOD = "POST"
_PATH = "/generate?stream=false"
_BODY = b'{"prompt": "hello"}'
_BODY_HASH = "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc"
_NONCE = 1752076800000000000


def _record(results, name, fn):
    try:
        fn()
        results.append({"name": name, "ok": True, "detail": ""})
    except Exception as exc:  # noqa: BLE001 - any failure is a failure here
        results.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {exc}"})


def _expect(results, name, error_type, fn):
    def inner():
        try:
            fn()
        except error_type:
            return
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                f"expected {error_type.__name__}, got {type(exc).__name__}: {exc}"
            )
        raise AssertionError(f"expected {error_type.__name__}, nothing raised")

    _record(results, name, inner)


def _check_golden(results):
    with open(_VECTORS, encoding="utf-8") as fh:
        data = json.load(fh)

    def payload_exact():
        payload = build_payload(
            scheme="ed25519",
            method=data["method"],
            path=data["path"],
            body=data["body"].encode(),
            nonce_ns=int(data["nonce"]),
            sender_ss58=data["vectors"][0]["sender_ss58"],
            receiver_ss58=data["vectors"][0]["receiver_ss58"],
        )
        expected = b"\n".join(
            [
                b"btauth/1",
                b"ed25519",
                b"POST",
                b"/generate?stream=false",
                data["body_sha256"].encode(),
                str(data["nonce"]).encode(),
                data["vectors"][0]["sender_ss58"].encode(),
                data["vectors"][0]["receiver_ss58"].encode(),
            ]
        )
        assert payload == expected
        assert body_hash(data["body"].encode()) == data["body_sha256"]

    _record(results, "payload is byte-exact (ed25519)", payload_exact)

    def ed25519_signature():
        v = data["vectors"][0]
        payload = build_payload(
            scheme="ed25519",
            method=data["method"],
            path=data["path"],
            body=data["body"].encode(),
            nonce_ns=int(data["nonce"]),
            sender_ss58=v["sender_ss58"],
            receiver_ss58=v["receiver_ss58"],
        )
        assert raw_verify(
            bytes.fromhex(v["signature_hex"]),
            payload,
            bytes.fromhex(v["sender_public_key_hex"]),
            CRYPTO_ED25519,
        )

    _record(results, "ed25519 golden signature verifies", ed25519_signature)

    def sr25519_signature():
        v = data["vectors"][1]
        payload = build_payload(
            scheme="sr25519",
            method=data["method"],
            path=data["path"],
            body=data["body"].encode(),
            nonce_ns=int(data["nonce"]),
            sender_ss58=v["sender_ss58"],
            receiver_ss58=v["receiver_ss58"],
        )
        assert raw_verify(
            bytes.fromhex(v["signature_hex"]),
            payload,
            bytes.fromhex(v["sender_public_key_hex"]),
            CRYPTO_SR25519,
        )

    _record(results, "sr25519 golden signature verifies", sr25519_signature)


def _check_ss58(results):
    known = [
        (
            "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        ),
        (
            "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee",
            "5FA9nQDVg267DEd8m1ZypXLBnvN7SFxYwV7ndqSYGiN9TTpu",
        ),
        (
            "8eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48",
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        ),
    ]

    def roundtrip():
        for pk_hex, addr in known:
            assert ss58_encode(bytes.fromhex(pk_hex)) == addr
            prefix, account = ss58_decode(addr)
            assert prefix == 42
            assert account.hex() == pk_hex

    _record(results, "SS58 known-address round-trips", roundtrip)


def _check_adversarial(results):
    sr = Keypair.generate(CRYPTO_SR25519)
    ed = Keypair.generate(CRYPTO_ED25519)
    bob = Keypair.generate(CRYPTO_SR25519)
    carol = Keypair.generate(CRYPTO_SR25519)
    now = 1_752_076_800_000_000_000

    def base_kwargs(key, receiver=bob.ss58_address):
        return dict(
            method=_METHOD,
            path=_PATH,
            body=_BODY,
            receiver_ss58=receiver,
            nonce_ns=_NONCE,
        )

    def verify_at(headers, body=_BODY, *, expected_type=None, **overrides):
        kwargs = dict(
            method=_METHOD,
            path=_PATH,
            body=body,
            self_hotkey_ss58=bob.ss58_address,
            now_ns=now,
            nonce_store=InMemoryNonceStore(),
        )
        kwargs.update(overrides)
        if expected_type is not None:
            kwargs["expected_crypto_type"] = expected_type
        return verify(headers, **kwargs)

    def valid_sr():
        headers = sign(sr, **base_kwargs(sr))
        caller = verify_at(headers, expected_type=CRYPTO_SR25519)
        assert caller.hotkey_ss58 == sr.ss58_address
        assert caller.nonce_ns == _NONCE
        assert caller.crypto_type == CRYPTO_SR25519

    _record(results, "sr25519 round-trip verifies", valid_sr)

    def valid_ed():
        headers = sign(ed, **base_kwargs(ed))
        caller = verify_at(headers, expected_type=CRYPTO_ED25519)
        assert caller.hotkey_ss58 == ed.ss58_address
        assert caller.crypto_type == CRYPTO_ED25519

    _record(results, "ed25519 round-trip verifies", valid_ed)

    def wrong_method():
        headers = sign(sr, **base_kwargs(sr))
        verify_at(headers, method="GET", expected_type=CRYPTO_SR25519)

    _expect(results, "tampered method -> BadSignature", BadSignature, wrong_method)

    def wrong_path():
        headers = sign(sr, **base_kwargs(sr))
        verify_at(headers, path="/generate?stream=true", expected_type=CRYPTO_SR25519)

    _expect(results, "tampered path -> BadSignature", BadSignature, wrong_path)

    def tampered_body():
        headers = sign(sr, **base_kwargs(sr))
        verify_at(headers, body=b'{"prompt": "world"}', expected_type=CRYPTO_SR25519)

    _expect(results, "tampered body -> BadSignature", BadSignature, tampered_body)

    def flipped_signature():
        headers = sign(sr, **base_kwargs(sr))
        sig = headers["X-Bittensor-Signature"]
        flipped = "0x" + ("00" + sig[4:] if sig[2:4] != "00" else "01" + sig[4:])
        headers = dict(headers)
        headers["X-Bittensor-Signature"] = flipped
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "flipped signature byte -> BadSignature", BadSignature, flipped_signature)

    def random_signature():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Signature"] = "0x" + "00" * 64
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "random signature -> BadSignature", BadSignature, random_signature)

    def random_public_key():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Hotkey"] = ss58_encode(bytes(range(32)))
        headers["X-Bittensor-Signature"] = "0x" + "00" * 64
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "random public key -> BadSignature", BadSignature, random_public_key)

    def ed25519_identity_forgery():
        identity = bytes([1]) + bytes(31)
        forgery_sig = identity + bytes(32)  # R = identity, S = 0
        for key in [
            identity,
            bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ]:
            headers = {
                "X-Bittensor-Version": "1",
                "X-Bittensor-Hotkey": ss58_encode(key),
                "X-Bittensor-Receiver": bob.ss58_address,
                "X-Bittensor-Nonce": str(now),
                "X-Bittensor-Crypto": "ed25519",
                "X-Bittensor-Signature": "0x" + forgery_sig.hex(),
            }
            try:
                verify_at(headers, expected_type=CRYPTO_ED25519)
            except BadSignature:
                continue
            raise AssertionError("small-order forgery was accepted")
        raise BadSignature("all forgery cases rejected")

    _expect(results, "ed25519 small-order/non-canonical forgery -> BadSignature", BadSignature, ed25519_identity_forgery)

    def huge_nonce_no_overflow():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Nonce"] = "9" * 30
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "huge nonce -> StaleRequest (no overflow)", StaleRequest, huge_nonce_no_overflow)

    def oversized_nonce():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Nonce"] = "9" * 400
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "oversized nonce -> MalformedAuth", MalformedAuth, oversized_nonce)

    def empty_hotkey():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Hotkey"] = ""
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "empty hotkey -> MalformedAuth", MalformedAuth, empty_hotkey)

    def short_hotkey():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Hotkey"] = "27"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "undecodable hotkey -> MalformedAuth", MalformedAuth, short_hotkey)

    def oversized_hotkey():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Hotkey"] = "1" * 100
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "oversized hotkey -> MalformedAuth", MalformedAuth, oversized_hotkey)

    def oversized_body():
        headers = sign(sr, **base_kwargs(sr))
        verify_at(headers, body=b"x" * 4096, max_body_bytes=1024, expected_type=CRYPTO_SR25519)

    _expect(results, "oversized body -> MalformedAuth", MalformedAuth, oversized_body)

    def wrong_receiver():
        headers = sign(sr, **base_kwargs(sr))
        verify_at(headers, expected_type=CRYPTO_SR25519, self_hotkey_ss58=carol.ss58_address)

    _expect(results, "wrong receiver -> WrongReceiver", WrongReceiver, wrong_receiver)

    def unbound_rejected():
        headers = sign(sr, method=_METHOD, path=_PATH, body=_BODY, nonce_ns=_NONCE)
        verify_at(headers, expected_type=CRYPTO_SR25519, require_receiver=True)

    _expect(results, "unbound request rejected -> WrongReceiver", WrongReceiver, unbound_rejected)

    def unbound_accepted():
        headers = sign(sr, method=_METHOD, path=_PATH, body=_BODY, nonce_ns=_NONCE)
        caller = verify_at(headers, expected_type=CRYPTO_SR25519, require_receiver=False)
        assert caller.hotkey_ss58 == sr.ss58_address

    _record(results, "unbound request accepted when allowed", unbound_accepted)

    def stale():
        kwargs = base_kwargs(sr)
        kwargs["nonce_ns"] = now - 11_000_000_000
        headers = sign(sr, **kwargs)
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "stale nonce -> StaleRequest", StaleRequest, stale)

    def future():
        kwargs = base_kwargs(sr)
        kwargs["nonce_ns"] = now + 3_000_000_000
        headers = sign(sr, **kwargs)
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "future nonce -> StaleRequest", StaleRequest, future)

    def replay():
        headers = sign(sr, **base_kwargs(sr))
        store = InMemoryNonceStore()
        kwargs = dict(
            method=_METHOD,
            path=_PATH,
            body=_BODY,
            self_hotkey_ss58=bob.ss58_address,
            expected_crypto_type=CRYPTO_SR25519,
            now_ns=now,
            nonce_store=store,
        )
        verify(headers, **kwargs)
        verify(headers, **kwargs)

    _expect(results, "replayed nonce -> ReplayedRequest", ReplayedRequest, replay)

    def missing_version():
        headers = sign(sr, **base_kwargs(sr))
        del headers["X-Bittensor-Version"]
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "missing version -> MalformedAuth", MalformedAuth, missing_version)

    def bad_version():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Version"] = "2"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "bad version -> MalformedAuth", MalformedAuth, bad_version)

    def bad_nonce():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Nonce"] = "abc"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "non-decimal nonce -> MalformedAuth", MalformedAuth, bad_nonce)

    def short_signature():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Signature"] = "0x1234"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "short signature -> MalformedAuth", MalformedAuth, short_signature)

    def conflicting_header():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Crypto"] = "ed25519"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "conflicting crypto header -> BadSignature", BadSignature, conflicting_header)

    def unknown_sender():
        clear_verifier(bob.ss58_address)
        try:
            headers = sign(sr, **base_kwargs(sr))
            verify_at(headers, expected_type=None)
        finally:
            clear_verifier(bob.ss58_address)

    _expect(results, "unconfigured sender -> BadSignature", BadSignature, unknown_sender)

    def corrupt_sender_address():
        headers = sign(sr, **base_kwargs(sr))
        address = headers["X-Bittensor-Hotkey"]
        headers["X-Bittensor-Hotkey"] = address[:-1] + ("X" if address[-1] != "X" else "Y")
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "invalid sender ss58 -> MalformedAuth", MalformedAuth, corrupt_sender_address)

    def unknown_crypto_header():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Crypto"] = "foo"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "unknown crypto header -> MalformedAuth", MalformedAuth, unknown_crypto_header)

    def hashed_scheme():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Crypto"] = "hashed"
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "hashed scheme -> BadSignature", BadSignature, hashed_scheme)

    def non_string_header():
        headers = sign(sr, **base_kwargs(sr))
        headers["X-Bittensor-Nonce"] = 123
        verify_at(headers, expected_type=CRYPTO_SR25519)

    _expect(results, "non-string header value -> MalformedAuth", MalformedAuth, non_string_header)

    def verifier_config_lookup():
        configure_verifier(bob.ss58_address, {sr.ss58_address: CRYPTO_SR25519})
        try:
            headers = sign(sr, **base_kwargs(sr))
            caller = verify_at(headers, expected_type=None)
            assert caller.hotkey_ss58 == sr.ss58_address
        finally:
            clear_verifier(bob.ss58_address)

    _record(results, "trusted-scheme registry lookup", verifier_config_lookup)


def run_conformance():
    results = []
    _check_golden(results)
    _check_ss58(results)
    _check_adversarial(results)
    return results


def _probe_main(args):
    import argparse

    from .probe import probe_url, print_results

    parser = argparse.ArgumentParser(prog="btauthkit probe")
    parser.add_argument("url")
    parser.add_argument("--receiver", required=True, help="the server's own hotkey (SS58)")
    parser.add_argument("--sender-seed", help="32-byte hex seed for a deterministic sender")
    parser.add_argument("--timeout", type=float, default=5.0)
    opts = parser.parse_args(args)

    try:
        sender_seed = bytes.fromhex(opts.sender_seed) if opts.sender_seed else None
        results = probe_url(opts.url, opts.receiver, sender_seed=sender_seed, timeout=opts.timeout)
    except (OSError, ValueError) as exc:
        print(f"Probe failed: {exc}", file=sys.stderr)
        return 1
    return print_results(results, "printed above")


def _emit_main(args):
    import argparse

    from .probe import emit_vectors

    parser = argparse.ArgumentParser(prog="btauthkit --emit-vectors")
    parser.add_argument("--emit-vectors", dest="directory", default="vectors-out")
    opts = parser.parse_args(args)
    written = emit_vectors(opts.directory)
    for path in written:
        print(f"wrote {path}")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "probe":
        return _probe_main(argv[1:])
    if argv and argv[0] == "--emit-vectors":
        return _emit_main(argv[1:])
    results = run_conformance()
    failed = [r for r in results if not r["ok"]]
    for r in results:
        mark = "PASS" if r["ok"] else "FAIL"
        print(f"{mark}  {r['name']}" + (f"  ({r['detail']})" if r["detail"] else ""))
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
