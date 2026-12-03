# Miner ↔ validator example

A stdlib-only miner and validator that speak `btauth/1`, in the same shape a
real subnet uses: the miner is an HTTP server that authenticates requests, the
validator is a client that signs them.

- `miner.py` — the server. `build_server(miner, validator_ss58, port)` wires
  up authentication; swap the toy `generate` handler for your model serving.
  Run it standalone with `--port` and `--exit-after <seconds>` (it stops
  itself; no signals needed).
- `validator.py` — the client. `query()` signs a request and posts it.
- `demo.py` — runs both in one process: prints the full signed-request
  transcript, shows a legitimate request accepted and a tampered request
  rejected, then runs the 17-case live probe against the same miner, and stops.

Run from the repository root:

```bash
python examples/miner_validator/demo.py
```

To probe an already-running endpoint, use `btauthkit probe <url> --receiver
<server-hotkey>` (add the printed probe sender hotkey to your server's trusted
set). The demo generates throwaway keys on the spot, so nothing touches a real
wallet, testnet, or mainnet.
