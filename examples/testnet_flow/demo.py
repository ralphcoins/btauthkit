"""Checkpoint #2: a real testnet metagraph in front of a btauth/1 gateway.

One process, no external server, exits by itself:

    python examples/testnet_flow/demo.py

It loads the committed testnet snapshot (or, with ``--refresh``, fetches a fresh
metagraph and pins it to a block hash), prints the real chain facts it is about
to rely on, decides three real neurons with the policy, starts the gateway, and
then runs four groups of requests against it:

* (a) a throwaway hotkey that is not registered on the subnet -> 403
  ``not_registered``;
* (b) the same kind of throwaway hotkey, admitted only because it was added
  through the policy's ``allow_hotkeys`` test overlay -> 200;
* (c) a request whose body was swapped after signing -> 401;
* (d) the whole adversarial matrix from ``btauthkit probe`` -> 17 rows.

The last line is machine-readable. The process exits 0 only if every case
behaved as expected.
"""

from __future__ import annotations

import argparse
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from btauthkit import CRYPTO_SR25519, Keypair, sign
from btauthkit.gateway import build_server
from btauthkit.probe import print_results, probe_url
from btauthkit.subnet import (
    ENDPOINTS,
    MetagraphPolicy,
    Snapshot,
    decode_metagraph,
    fetch_metagraph,
    snapshot_path,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_NETUID = 1
DEFAULT_SNAPSHOT = snapshot_path(f"testnet-netuid-{DEFAULT_NETUID}.json")
MIN_STAKE_TAO = 100.0
PATH = "/generate"
TIMEOUT = 5.0


def _post(url, key, body, *, sign_body=None, receiver=None, method="POST"):
    """Send one signed request; return (status, parsed json body)."""
    headers = sign(
        key,
        method=method,
        path=PATH,
        body=body if sign_body is None else sign_body,
        receiver_ss58=receiver,
    )
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"error": raw.decode("utf-8", "replace")}


def _pick_showcase(policy, snapshot):
    """Three real neurons that exercise three different policy branches."""
    permitted = [n for n in snapshot.neurons if n.validator_permit]
    unpermitted = [n for n in snapshot.neurons if not n.validator_permit]
    picks = []
    if permitted:
        picks.append(max(permitted, key=lambda n: n.stake_rao))
    if unpermitted:
        picks.append(max(unpermitted, key=lambda n: n.stake_rao))
    if permitted:
        picks.append(min(permitted, key=lambda n: n.stake_rao))
    seen, unique = set(), []
    for neuron in picks:
        if neuron.uid not in seen:
            seen.add(neuron.uid)
            unique.append(neuron)
    return unique


def run(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--netuid", type=int, default=DEFAULT_NETUID)
    parser.add_argument("--network", choices=sorted(ENDPOINTS), default="test")
    parser.add_argument("--snapshot", type=Path, default=DEFAULT_SNAPSHOT)
    parser.add_argument("--refresh", action="store_true", help="fetch a live metagraph first")
    parser.add_argument("--save", type=Path, help="write the fetched snapshot here (with --refresh)")
    parser.add_argument("--min-stake-tao", type=float, default=MIN_STAKE_TAO)
    args = parser.parse_args(argv)

    if args.refresh:
        snapshot = fetch_metagraph(args.netuid, args.network)
        source = f"live fetch from {snapshot.endpoint} at block {snapshot.block_number}"
        if args.save:
            saved = snapshot.save(args.save)
            source += f" (saved to {saved})"
    else:
        loaded_from = snapshot_path(args.snapshot)
        snapshot = Snapshot.load(loaded_from)
        try:
            shown = loaded_from.resolve().relative_to(ROOT)
        except ValueError:
            shown = loaded_from
        source = f"{shown} (captured {snapshot.fetched_at})"
    if snapshot.netuid != args.netuid:
        parser.error(f"snapshot is for netuid {snapshot.netuid}, not {args.netuid}")

    decoded = decode_metagraph(snapshot.raw_scale)
    if [n.hotkey_ss58 for n in decoded] != [n.hotkey_ss58 for n in snapshot.neurons]:
        raise SystemExit("stored neurons disagree with a fresh decode of the stored payload")

    facts = snapshot.facts
    permitted = sum(1 for neuron in snapshot.neurons if neuron.validator_permit)
    print("=== btauthkit checkpoint #2: real testnet metagraph behind a btauth/1 gateway ===")
    print(f"source:        {source}")
    print(f"network:       {snapshot.network} ({snapshot.endpoint})")
    print(f"subnet:        netuid {snapshot.netuid} name={facts.name!r} symbol={facts.symbol!r}")
    print(f"block:         {snapshot.block_number} hash={snapshot.block_hash or 'not recorded'}")
    print(f"metagraph:     {snapshot.neuron_count} neurons ({permitted} with a validator permit), "
          f"tempo={facts.tempo}, max_uids={facts.max_uids}")
    compared = len(snapshot.crosscheck[0]["compared_fields"]) if snapshot.crosscheck else 0
    print(f"decoded:       {len(decoded)} neurons re-decoded from {len(snapshot.raw_scale)} payload bytes, "
          f"{len(snapshot.crosscheck)} uid(s) cross-checked against neuronInfo_getNeuronLite "
          f"({compared} identity fields each)")
    checklist = ", ".join(f"uid {item['uid']}: {'match' if item.get('matched') else 'MISMATCH'}"
                          for item in snapshot.crosscheck) or "none recorded"
    print(f"cross-check:   {checklist}")

    policy = MetagraphPolicy(
        snapshot,
        require_validator_permit=True,
        min_stake_tao=args.min_stake_tao,
    )
    print(f"policy:        {policy.summary()}")
    print()

    print("--- three real neurons from this metagraph, decided by the policy ---")
    shown = []
    for neuron in _pick_showcase(policy, snapshot):
        decision = policy(neuron.hotkey_ss58)
        shown.append((neuron, decision))
        print(f"  uid {neuron.uid:3d} {neuron.hotkey_ss58}  stake={neuron.stake_tao:,.3f} TAO "
              f"permit={int(neuron.validator_permit)}")
        print(f"          -> allowed={decision.allowed} reason={decision.reason}")
    print()

    overlay_key = Keypair.generate(CRYPTO_SR25519)
    other_key = Keypair.generate(CRYPTO_SR25519)
    miner = Keypair.generate(CRYPTO_SR25519)
    overlay_policy = MetagraphPolicy(
        snapshot,
        require_validator_permit=True,
        min_stake_tao=args.min_stake_tao,
        allow_hotkeys=[overlay_key.ss58_address],
    )
    server = build_server(miner, overlay_policy, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}{PATH}"
    print("--- gateway ---")
    print(f"gateway hotkey: {miner.ss58_address}")
    print(f"listening on:   {url}")
    print(f"policy:         {overlay_policy.summary()}")
    print()
    print("TEST FIXTURE, NOT CHAIN STATE: the gateway policy carries an allow_hotkeys")
    print(f"  overlay holding one throwaway hotkey, {overlay_key.ss58_address}.")
    print("  It exists only so this demo can show an accepted request; no allow-list")
    print("  entries are read from the chain and a production gateway leaves it empty.")
    print()

    cases = []

    def record(case_id, expected_status, expected_reason, status, payload):
        reason = payload.get("reason")
        if reason is None:
            reason = (payload.get("policy") or {}).get("reason")
        ok = status == expected_status and (expected_reason is None or reason == expected_reason)
        cases.append({"id": case_id, "ok": ok, "status": status, "reason": reason})
        expect = f"{expected_status}" + (f" {expected_reason}" if expected_reason else "")
        print(f"  {'PASS' if ok else 'FAIL'}  {case_id:<16} status {status} (expect {expect})")
        return ok

    body = b'{"prompt": "hello"}'

    print("--- (a) throwaway hotkey that is not registered on netuid 1 ---")
    status, payload = _post(url, other_key, body, receiver=miner.ss58_address)
    print(f"  reason: {payload.get('reason')} status={status}")
    record("not-registered", 403, "not_registered", status, payload)

    print("--- (b) throwaway hotkey admitted through the test overlay ---")
    status, payload = _post(url, overlay_key, body, receiver=miner.ss58_address)
    print(f"  reason: {payload.get('policy', {}).get('reason')} "
          f"source={(payload.get('policy') or {}).get('detail', {}).get('source')}")
    record("overlay-allowed", 200, "allowed", status, payload)

    print("--- (c) tampered request: body swapped after signing ---")
    status, payload = _post(url, overlay_key, b'{"prompt": "goodbye"}', sign_body=body,
                            receiver=miner.ss58_address)
    print(f"  error: {payload.get('error')}")
    record("tampered", 401, None, status, payload)
    print()

    print("--- (d) adversarial matrix from btauthkit probe against the same gateway ---")
    results = probe_url(url, miner.ss58_address, sender_seed=overlay_key.seed)
    probe_code = print_results(results, "printed above")
    print()

    server.shutdown()
    thread.join(timeout=5)
    server.server_close()

    real_decisions = len(shown)
    all_ok = all(case["ok"] for case in cases) and probe_code == 0
    summary = {
        "network": f"{snapshot.network}:{snapshot.netuid}",
        "block": snapshot.block_number,
        "neurons": snapshot.neuron_count,
        "policy_cases": f"{sum(1 for case in cases if case['ok'])}/{len(cases)}",
        "probe_cases": f"{sum(1 for row in results if row['ok'])}/{len(results)}",
        "real_decisions": real_decisions,
        "overlay": 1,
        "ok": all_ok,
    }
    line = (
        "SUMMARY checkpoint2 "
        f"subnet={summary['network']} block={summary['block']} neurons={summary['neurons']} "
        f"real_decisions={summary['real_decisions']} policy_cases={summary['policy_cases']} "
        f"probe_cases={summary['probe_cases']} overlay_hotkeys={summary['overlay']} "
        f"exit={'ok' if all_ok else 'failed'}"
    )
    print(line)
    print("server stopped, nothing left running")
    return 0 if all_ok else 1


def main(argv=None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
