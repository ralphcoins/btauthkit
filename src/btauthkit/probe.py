"""Live conformance probing against a running miner or validator endpoint.

``btauthkit probe <url> --receiver <ss58>`` signs the adversarial matrix with a
throwaway hotkey and sends each case over HTTP. The valid case must be
accepted (2xx); every tampered case must be rejected (4xx). The target server
must trust the probe's sender hotkey (add it to your server's trusted-sender
set), and the receiver argument must be the server's own hotkey, which it
advertises.
"""

import base64
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import (
    CRYPTO_SR25519,
    Keypair,
    sign,
)

_METHOD = "POST"
_PATH = "/generate?stream=false"
_BODY = b'{"prompt": "hello"}'
_TIMEOUT = 5.0


def _fresh(sender, receiver, *, nonce_ns=None, method=_METHOD, path=_PATH, body=_BODY):
    return {
        "method": method,
        "path": path,
        "body": body,
        "headers": sign(
            sender,
            method=method,
            path=path,
            body=body,
            receiver_ss58=receiver,
            nonce_ns=nonce_ns,
        ),
    }


def build_cases(sender: Keypair, receiver: str, *, other_hotkey: str, now_ns: int | None = None, path: str = _PATH) -> list[dict]:
    """The adversarial matrix as (request, expected outcome) descriptors."""
    now = time.time_ns() if now_ns is None else now_ns
    cases = []

    def add(case_id, name, request, expect):
        cases.append({"id": case_id, "name": name, "request": request, "expect": expect})

    valid = _fresh(sender, receiver, path=path, nonce_ns=now)
    add("valid", "valid request", valid, "accept")
    add("replay", "replayed request", valid, "ReplayedRequest")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["method"] = "GET"
    add("wrong-method", "tampered method", m, "BadSignature")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["path"] = path + ("&" if "?" in path else "?") + "btauthkit_tampered=1"
    add("wrong-path", "tampered path", m, "BadSignature")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["body"] = b'{"prompt": "world"}'
    add("tampered-body", "tampered body", m, "BadSignature")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    sig = m["headers"]["X-Bittensor-Signature"]
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Signature"] = "0x" + ("00" + sig[4:] if sig[2:4] != "00" else "01" + sig[4:])
    add("flipped-signature", "flipped signature byte", m, "BadSignature")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Receiver"] = other_hotkey
    add("wrong-receiver", "wrong receiver", m, "WrongReceiver")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    del m["headers"]["X-Bittensor-Receiver"]
    add("unbound", "unbound request", m, "WrongReceiver")

    m = _fresh(sender, receiver, path=path, nonce_ns=now - 11_000_000_000)
    add("stale", "stale nonce", m, "StaleRequest")

    m = _fresh(sender, receiver, path=path, nonce_ns=now + 3_000_000_000)
    add("future", "future nonce", m, "StaleRequest")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    del m["headers"]["X-Bittensor-Version"]
    add("missing-version", "missing version", m, "MalformedAuth")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Version"] = "2"
    add("bad-version", "bad version", m, "MalformedAuth")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Nonce"] = "abc"
    add("bad-nonce", "non-decimal nonce", m, "MalformedAuth")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Signature"] = "0x1234"
    add("short-signature", "short signature", m, "MalformedAuth")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Crypto"] = "ed25519"
    add("conflicting-crypto", "conflicting crypto header", m, "BadSignature")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Crypto"] = "foo"
    add("unknown-crypto", "unknown crypto header", m, "MalformedAuth")

    m = _fresh(sender, receiver, path=path, nonce_ns=now)
    m["headers"] = dict(m["headers"])
    m["headers"]["X-Bittensor-Signature"] = "0x" + "00" * 64
    add("random-signature", "random signature", m, "BadSignature")

    return cases


def _post(url, request, timeout):
    # ``url`` names the server origin; the signed request target is sent as-is,
    # so the wire path matches the signed path byte-for-byte.
    parts = urlsplit(url)
    target = urlunsplit((parts.scheme, parts.netloc, request["path"], "", ""))
    data = request["body"]
    req = urllib.request.Request(target, data=data, headers=request["headers"], method=request["method"])
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def probe_url(url: str, receiver: str, *, sender_seed: bytes | None = None, timeout: float = _TIMEOUT) -> list[dict]:
    """Run the adversarial matrix against a live endpoint."""
    sender = Keypair.from_seed(sender_seed, CRYPTO_SR25519) if sender_seed else Keypair.generate(CRYPTO_SR25519)
    print(f"probing with sender hotkey: {sender.ss58_address}", flush=True)
    other = Keypair.generate(CRYPTO_SR25519)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("probe URL must be an HTTP(S) URL")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    cases = build_cases(sender, receiver, other_hotkey=other.ss58_address, path=path)
    results = []
    for case in cases:
        status = _post(url, case["request"], timeout)
        accepted = 200 <= status < 300
        ok = accepted if case["expect"] == "accept" else status in (401, 403)
        if case["expect"] != "accept" and not results[0]["ok"]:
            ok = False
        results.append(
            {
                "id": case["id"],
                "name": case["name"],
                "status": status,
                "expect": case["expect"],
                "ok": ok,
            }
        )
    return results


def print_results(results, sender_hotkey):
    failed = [r for r in results if not r["ok"]]
    if sender_hotkey != "printed above":
        print(f"probing with sender hotkey: {sender_hotkey}")
    for r in results:
        mark = "PASS" if r["ok"] else "FAIL"
        print(f"{mark}  {r['name']:<28} status {r['status']}  (expect {r['expect']})")
    print(f"\n{len(results) - len(failed)}/{len(results)} probe cases behaved as expected")
    return 1 if failed else 0


def emit_vectors(directory) -> list[Path]:
    """Write golden.json and a pre-signed adversarial.json for other languages."""
    from ._crypto import CRYPTO_SR25519

    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    sender = Keypair.generate(CRYPTO_SR25519)
    receiver = Keypair.generate(CRYPTO_SR25519)
    other = Keypair.generate(CRYPTO_SR25519)
    now = 1752076800000000000
    cases = build_cases(sender, receiver.ss58_address, other_hotkey=other.ss58_address, now_ns=now)
    encoded = _fresh(sender, receiver.ss58_address, nonce_ns=now, path="/a%20b?q=%2F")
    cases.append({"id": "encoded-path", "name": "encoded request target", "request": encoded, "expect": "accept"})
    for case_id, header, value in (("empty-hotkey", "X-Bittensor-Hotkey", ""), ("huge-nonce", "X-Bittensor-Nonce", "9" * 400)):
        request = _fresh(sender, receiver.ss58_address, nonce_ns=now)
        request["headers"][header] = value
        cases.append({"id": case_id, "name": case_id, "request": request, "expect": "MalformedAuth"})
    ed = Keypair.generate("ed25519")
    request = _fresh(ed, receiver.ss58_address, nonce_ns=now)
    cases.append({"id": "ed25519-valid", "name": "ed25519 request", "request": request, "expect": "accept", "crypto_type": "ed25519"})
    identity = bytes.fromhex("ee" + "ff" * 30 + "7f")
    from . import ss58_encode
    request = _fresh(ed, receiver.ss58_address, nonce_ns=now)
    request["headers"]["X-Bittensor-Hotkey"] = ss58_encode(identity)
    request["headers"]["X-Bittensor-Signature"] = "0x" + (bytes([1]) + bytes(63)).hex()
    cases.append({"id": "ed25519-noncanonical", "name": "noncanonical identity forgery", "request": request, "expect": "BadSignature", "crypto_type": "ed25519"})

    payload = {
        "protocol": "btauth/1",
        "reference_now_ns": str(now),
        "crypto_type": "sr25519",
        "sender_ss58": sender.ss58_address,
        "receiver_ss58": receiver.ss58_address,
        "note": (
            "Each case is a complete request to verify offline with "
            "self_hotkey_ss58=receiver_ss58, expected_crypto_type=sr25519, "
            "now_ns=reference_now_ns, a fresh replay store, and require_receiver=True. "
            "sr25519 signatures are randomized, so these bytes are pinned, not reproducible."
        ),
        "cases": [
            {
                "id": c["id"],
                "name": c["name"],
                "method": c["request"]["method"],
                "path": c["request"]["path"],
                "body_base64": base64.b64encode(c["request"]["body"]).decode(),
                "headers": c["request"]["headers"],
                "expect": c["expect"],
                "crypto_type": c.get("crypto_type", "sr25519"),
                "prime_replay": c["id"] == "replay",
            }
            for c in cases
        ],
    }
    target = out / "adversarial.json"
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out / "golden.json").write_bytes(
        (Path(__file__).parent / "vectors" / "golden.json").read_bytes()
    )
    return [out / "golden.json", target]
