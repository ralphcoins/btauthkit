"""Read-only Bittensor chain access and a metagraph-derived call policy.

The point of this module is narrow and deliberate: a miner (or any server)
should be able to answer "is this hotkey registered on *my* subnet, and does it
hold enough stake to be worth serving?" without installing the Bittensor SDK,
torch, or a Substrate client. It talks to the public Subtensor JSON-RPC
endpoints over ``urllib``, decodes the returned bytes itself, and turns the
result into a callable policy that plugs into ``btauthkit.verify``.

Everything here is read-only. No extrinsic is ever built or submitted.

Payload layout
--------------

``subnetInfo_getMetagraph`` returns the SCALE encoding of the pallet's
``Metagraph<AccountId>`` struct (``pallets/subtensor/src/rpc_info/metagraph.rs``
in RaoFoundation/subtensor) prefixed by a single ``0x01`` format byte, with
``AccountId`` encoded as its 32 raw bytes. The decoder below follows that
struct's field order and is verified rather than assumed:

* the parse must consume the buffer exactly, to the last byte;
* ``name`` and ``symbol`` must decode as UTF-8;
* every per-UID vector must hold either the same number of entries as the
  hotkey vector or none at all, and that count must equal the struct's own
  ``num_uids`` field;
* hotkeys must be unique, and every hotkey and coldkey must round-trip through
  SS58;
* axon endpoints must be plausible (an IPv4/IPv6 address, never the unspecified
  or broadcast address, a nonzero port);
* ``fetch_metagraph`` re-reads at least two UIDs from
  ``neuronInfo_getNeuronLite`` at the same block hash and compares them field
  by field against the decoded metagraph.

Any failure raises ``MetagraphDecodeError`` instead of returning numbers that
merely look plausible.

Fields this runtime leaves empty
--------------------------------

On the runtime observed (Substrate ``specVersion`` 502) the ``pruning_score``,
``trust`` and ``rank`` vectors come back empty, so those fields are omitted
from ``Neuron`` rather than filled with zeros. Everything present is decoded:
uid, hotkey, coldkey, stake (total, alpha and tao), validator permit, activity,
axon, emission, dividends, incentive, consensus, last update and the
registration block.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from ._scale import Reader, ScaleError
from ._ss58 import ss58_decode, ss58_encode

ENDPOINTS = {
    "test": "https://test.finney.opentensor.ai",
    "finney": "https://entrypoint-finney.opentensor.ai",
}

RAO_PER_TAO = 1_000_000_000
# Bittensor stores dividends, incentive, consensus and trust as PerU16.
PERU16_DENOMINATOR = 65535
# The metagraph and neuron RPC payloads prefix the SCALE struct with this byte.
FORMAT_TAG = 0x01

SCHEMA = "btauthkit-metagraph-snapshot/1"
DECODER = "btauthkit/subnet scale-metagraph/1"

# Snapshots ship with the repository, so a relative path is resolved against
# this directory rather than against whatever directory the caller runs from.
DATA_DIR = Path(__file__).resolve().parents[2] / "data"


def snapshot_path(path) -> Path:
    """Resolve a snapshot path: absolute as given, relative against ``DATA_DIR``.

    ``"testnet-netuid-1.json"`` and ``"data/testnet-netuid-1.json"`` both name
    the committed capture, from any working directory. Pass an absolute path to
    read a file kept somewhere else.
    """
    candidate = Path(path).expanduser()
    if candidate.is_absolute():
        return candidate
    parts = candidate.parts
    if parts and parts[0] == DATA_DIR.name:
        candidate = Path(*parts[1:])
    return DATA_DIR / candidate

REASON_ALLOWED = "allowed"
REASON_NOT_REGISTERED = "not_registered"
REASON_NO_PERMIT = "no_validator_permit"
REASON_STAKE_FLOOR = "stake_below_floor"

_AXON_LEN = 34  # u64 block, u32 version, u128 ip, u16 port, u8 ip_type, u8 protocol, 2x u8
_PROMETHEUS_LEN = 31  # u64 block, u32 version, u128 ip, u16 port, u8 ip_type
_USER_AGENT = "btauthkit/0.1 (read-only metagraph reader)"


class ChainError(RuntimeError):
    """A JSON-RPC call failed, timed out, or returned something unusable."""


class MetagraphDecodeError(ValueError):
    """The payload did not satisfy the documented layout or validations."""


# --------------------------------------------------------------------------
# JSON-RPC
# --------------------------------------------------------------------------


class RpcClient:
    """A minimal JSON-RPC 2.0 client: timeout, one retry, paced calls.

    ``min_interval`` spaces consecutive calls so a loop over neurons cannot
    turn into a burst against a public endpoint.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        timeout: float = 10.0,
        retries: int = 1,
        min_interval: float = 1.0,
    ):
        if not isinstance(endpoint, str) or not endpoint.startswith(("http://", "https://")):
            raise ValueError("RPC endpoint must be an HTTP(S) URL")
        self.endpoint = endpoint
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.min_interval = max(0.0, float(min_interval))
        self._last_call = 0.0
        self._next_id = 0

    def _pace(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.monotonic()

    def call(self, method: str, params: Sequence = ()):
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": list(params)}
        ).encode()
        self._next_id += 1
        last_error: Exception | None = None
        for _attempt in range(self.retries + 1):
            self._pace()
            request = urllib.request.Request(
                self.endpoint,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
            except urllib.error.HTTPError as exc:
                last_error = ChainError(f"{method}: HTTP {exc.code} from {self.endpoint}")
                if exc.code < 500:
                    break
                continue
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
                last_error = ChainError(f"{method}: transport error: {exc}")
                continue
            try:
                document = json.loads(raw)
            except ValueError:
                raise ChainError(f"{method}: response was not JSON") from None
            if not isinstance(document, dict):
                raise ChainError(f"{method}: response was not a JSON object")
            if document.get("error") is not None:
                error = document["error"]
                message = error.get("message") if isinstance(error, dict) else str(error)
                raise ChainError(f"{method}: {message}")
            if "result" not in document:
                raise ChainError(f"{method}: response had no result")
            return document["result"]
        raise last_error or ChainError(f"{method}: no response")


# --------------------------------------------------------------------------
# Decoded data
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Neuron:
    """One metagraph element, decoded from chain state."""

    uid: int
    hotkey_ss58: str
    coldkey_ss58: str
    stake_rao: int
    alpha_stake_rao: int
    tao_stake_rao: int
    validator_permit: bool
    active: bool
    axon_ip: str | None
    axon_port: int | None
    axon_type: str | None
    emission_rao: int
    dividends: float | None = None
    incentive: float | None = None
    consensus: float | None = None
    last_update: int | None = None
    block_at_registration: int | None = None

    @property
    def stake_tao(self) -> float:
        return self.stake_rao / RAO_PER_TAO

    @property
    def emission_tao(self) -> float:
        return self.emission_rao / RAO_PER_TAO

    def as_dict(self) -> dict:
        return {
            "uid": self.uid,
            "hotkey": self.hotkey_ss58,
            "coldkey": self.coldkey_ss58,
            "stake_rao": self.stake_rao,
            "stake_tao": round(self.stake_tao, 9),
            "alpha_stake_rao": self.alpha_stake_rao,
            "tao_stake_rao": self.tao_stake_rao,
            "validator_permit": self.validator_permit,
            "active": self.active,
            "axon_ip": self.axon_ip,
            "axon_port": self.axon_port,
            "axon_type": self.axon_type,
            "emission_rao": self.emission_rao,
            "emission_tao": round(self.emission_tao, 9),
            "dividends": self.dividends,
            "incentive": self.incentive,
            "consensus": self.consensus,
            "last_update": self.last_update,
            "block_at_registration": self.block_at_registration,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Neuron":
        return cls(
            uid=int(data["uid"]),
            hotkey_ss58=data["hotkey"],
            coldkey_ss58=data["coldkey"],
            stake_rao=int(data["stake_rao"]),
            alpha_stake_rao=int(data["alpha_stake_rao"]),
            tao_stake_rao=int(data["tao_stake_rao"]),
            validator_permit=bool(data["validator_permit"]),
            active=bool(data["active"]),
            axon_ip=data.get("axon_ip"),
            axon_port=data.get("axon_port"),
            axon_type=data.get("axon_type"),
            emission_rao=int(data["emission_rao"]),
            dividends=data.get("dividends"),
            incentive=data.get("incentive"),
            consensus=data.get("consensus"),
            last_update=data.get("last_update"),
            block_at_registration=data.get("block_at_registration"),
        )


@dataclass(frozen=True)
class MetagraphFacts:
    """Subnet-level fields from the same payload (not per-neuron)."""

    netuid: int
    name: str
    symbol: str
    block: int
    tempo: int
    num_uids: int
    max_uids: int
    max_validators: int
    registration_allowed: bool
    burn_tao: float
    identities: int = 0

    def as_dict(self) -> dict:
        return {
            "netuid": self.netuid,
            "name": self.name,
            "symbol": self.symbol,
            "block": self.block,
            "tempo": self.tempo,
            "num_uids": self.num_uids,
            "max_uids": self.max_uids,
            "max_validators": self.max_validators,
            "registration_allowed": self.registration_allowed,
            "burn_tao": self.burn_tao,
            "identities": self.identities,
        }


DEFAULT_LIMITATIONS = (
    "pruning_score, trust and rank are returned as empty vectors by the runtime "
    "this snapshot came from (Substrate specVersion 502), so they are omitted "
    "rather than reported as zero.",
    "stake_rao is the metagraph's total_stake in rao. neuronInfo_getNeuronLite "
    "reports the hotkey's alpha stake entry, a different quantity: they read "
    "about 2% apart for a neuron that also holds TAO stake. That is why stake is "
    "not part of the field-by-field cross-check, which instead compares hotkey, "
    "coldkey, uid, activity, permit, emission, last update and the axon endpoint "
    "(and each cross-check entry records both stake figures).",
    "the block hash is the canonical hash of the metagraph's own block, and the "
    "neuron cross-check calls were pinned to that same hash.",
)

# Fields the neuron RPC and the metagraph must agree on exactly. ``stake`` is
# not among them: the two RPCs report different stake quantities (see above).
COMPARED_FIELDS = (
    "uid",
    "hotkey",
    "coldkey",
    "active",
    "validator_permit",
    "emission_rao",
    "last_update",
    "axon_ip",
    "axon_port",
)


@dataclass
class Snapshot:
    """A metagraph capture that can be replayed offline.

    ``raw_scale`` keeps the exact RPC payload so a later reader can re-decode
    and re-validate instead of trusting the stored JSON.
    """

    network: str
    endpoint: str
    netuid: int
    block_number: int
    block_hash: str | None
    fetched_at: str
    facts: MetagraphFacts
    neurons: tuple[Neuron, ...]
    raw_scale: bytes
    crosscheck: tuple[dict, ...] = ()
    limitations: tuple[str, ...] = DEFAULT_LIMITATIONS

    @property
    def neuron_count(self) -> int:
        return len(self.neurons)

    def by_hotkey(self, hotkey_ss58: str) -> Neuron | None:
        for neuron in self.neurons:
            if neuron.hotkey_ss58 == hotkey_ss58:
                return neuron
        return None

    def summary(self) -> str:
        permitted = sum(1 for neuron in self.neurons if neuron.validator_permit)
        return (
            f"{self.network} netuid {self.netuid} ({self.facts.name}/{self.facts.symbol}) "
            f"at block {self.block_number}: {self.neuron_count} neurons, "
            f"{permitted} with a validator permit"
        )

    def as_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "decoder": DECODER,
            "network": self.network,
            "endpoint": self.endpoint,
            "netuid": self.netuid,
            "block_number": self.block_number,
            "block_hash": self.block_hash,
            "fetched_at": self.fetched_at,
            "subnet": self.facts.as_dict(),
            "scale": {
                "format_tag": FORMAT_TAG,
                "bytes": len(self.raw_scale),
                "raw_b64": base64.b64encode(self.raw_scale).decode("ascii"),
            },
            "neuron_count": self.neuron_count,
            "neurons": [neuron.as_dict() for neuron in self.neurons],
            "crosscheck": list(self.crosscheck),
            "limitations": list(self.limitations),
        }

    def save(self, path) -> Path:
        """Write the capture; a relative path resolves against the repo's ``data/``."""
        target = snapshot_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.as_dict(), indent=1) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, path) -> "Snapshot":
        """Load a capture; a relative path resolves against the repo's ``data/``.

        The stored subnet fields and neurons are re-decoded from the payload the
        file carries and must match it exactly, so editing a stake or a permit
        in the JSON makes the file fail to load instead of quietly changing a
        policy decision.
        """
        target = snapshot_path(path)
        data = json.loads(target.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA:
            raise ValueError(f"not a {SCHEMA} document: {target}")
        raw_scale = base64.b64decode(data["scale"]["raw_b64"])
        facts = MetagraphFacts(**data["subnet"])
        neurons = tuple(Neuron.from_dict(item) for item in data["neurons"])
        decoded_facts, decoded_neurons = decode_metagraph_with_facts(raw_scale)
        if decoded_facts != facts or decoded_neurons != neurons:
            raise MetagraphDecodeError(
                f"{target}: the stored subnet fields and neurons do not match the SCALE "
                "payload the file carries; refusing a snapshot whose fields were edited"
            )
        return cls(
            network=data["network"],
            endpoint=data["endpoint"],
            netuid=int(data["netuid"]),
            block_number=int(data["block_number"]),
            block_hash=data.get("block_hash"),
            fetched_at=data["fetched_at"],
            facts=facts,
            neurons=neurons,
            raw_scale=raw_scale,
            crosscheck=tuple(data.get("crosscheck", ())),
            limitations=tuple(data.get("limitations", DEFAULT_LIMITATIONS)),
        )


# --------------------------------------------------------------------------
# Decoding: metagraph
# --------------------------------------------------------------------------


def _read_utf8_vec(reader: Reader) -> str:
    return bytes(reader.compact() for _ in range(reader.vec_len())).decode("utf-8")


def _read_axon(reader: Reader) -> dict:
    axon = {
        "block": reader.u64(),
        "version": reader.u32(),
        "ip_int": reader.u128(),
        "port": reader.u16(),
        "ip_type": reader.u8(),
        "protocol": reader.u8(),
    }
    reader.u8()
    reader.u8()
    return axon


def _axon_endpoint(axon: dict) -> tuple[str | None, int | None, str | None]:
    ip_int = axon["ip_int"]
    if ip_int == 0:
        return None, None, None
    if axon["ip_type"] == 4:
        if ip_int >= 1 << 32:
            raise MetagraphDecodeError(
                f"axon ip {ip_int} does not fit an IPv4 address but is tagged ip_type 4"
            )
        address = ipaddress.IPv4Address(ip_int)
        kind = "ipv4"
    elif axon["ip_type"] == 6:
        address = ipaddress.IPv6Address(ip_int)
        kind = "ipv6"
    else:
        raise MetagraphDecodeError(
            f"axon ip_type {axon['ip_type']} is neither 4 nor 6 while the ip is nonzero"
        )
    if address.is_unspecified or address.is_multicast:
        raise MetagraphDecodeError(f"axon address {address} is unspecified or multicast")
    if kind == "ipv4" and int(address) == 0xFFFFFFFF:
        raise MetagraphDecodeError("axon address is the IPv4 broadcast address")
    if not 0 < axon["port"] <= 65535:
        raise MetagraphDecodeError(f"axon port {axon['port']} is not a usable port")
    return str(address), axon["port"], kind


def _check_length(label: str, values: Sequence, expected: int) -> Sequence:
    if len(values) not in (0, expected):
        raise MetagraphDecodeError(
            f"{label} vector holds {len(values)} entries, expected {expected} or none"
        )
    return values


def _per_u16(value: int) -> float:
    return value / PERU16_DENOMINATOR


def decode_metagraph_with_facts(raw_scale: bytes) -> tuple[MetagraphFacts, tuple[Neuron, ...]]:
    """Decode and validate a ``subnetInfo_getMetagraph`` payload."""
    if not isinstance(raw_scale, (bytes, bytearray)) or not raw_scale:
        raise MetagraphDecodeError("metagraph payload must be nonempty bytes")
    reader = Reader(bytes(raw_scale))
    try:
        tag = reader.u8()
        if tag != FORMAT_TAG:
            raise MetagraphDecodeError(
                f"payload starts with 0x{tag:02x}, expected the 0x01 format tag"
            )
        netuid = reader.compact()
        name = _read_utf8_vec(reader)
        symbol = _read_utf8_vec(reader)
        if reader.option_tag():
            raise MetagraphDecodeError(
                "the subnet identity is set; its layout varies between runtimes and "
                "this decoder does not guess at it"
            )
        reader.compact()  # network_registered_at
        reader.fixed(32)  # owner hotkey
        reader.fixed(32)  # owner coldkey
        block = reader.compact()
        tempo = reader.compact()
        reader.compact()  # last_step
        reader.compact()  # blocks_since_last_step
        for _ in range(10):  # subnet_emission .. subnet_volume
            reader.compact()
        reader.fixed(16)  # moving_price (I96F32)
        reader.compact()  # rho
        reader.compact()  # kappa
        reader.compact()  # min_allowed_weights
        reader.compact()  # max_weights_limit
        reader.compact()  # weights_version
        reader.compact()  # weights_rate_limit
        reader.compact()  # activity_cutoff
        max_validators = reader.compact()
        num_uids = reader.compact()
        max_uids = reader.compact()
        burn_rao = reader.compact()
        reader.compact()  # difficulty
        registration_allowed = reader.boolean()
        reader.boolean()  # pow_registration_allowed
        for _ in range(10):  # immunity_period .. serving_rate_limit
            reader.compact()
        reader.boolean()  # commit_reveal_weights_enabled
        reader.compact()  # commit_reveal_period
        reader.boolean()  # liquid_alpha_enabled
        reader.compact()  # alpha_high
        reader.compact()  # alpha_low
        reader.compact()  # bonds_moving_avg

        hotkeys = reader.vec(lambda: reader.fixed(32))
        count = len(hotkeys)
        if count == 0:
            raise MetagraphDecodeError("metagraph has no neurons")
        if count != num_uids:
            raise MetagraphDecodeError(
                f"num_uids says {num_uids} but the hotkey vector holds {count}"
            )
        coldkeys = _check_length("coldkey", reader.vec(lambda: reader.fixed(32)), count)
        if len(coldkeys) != count:
            raise MetagraphDecodeError("coldkey vector is empty while hotkeys is not")

        identity_count = reader.vec_len()
        if identity_count != count:
            raise MetagraphDecodeError(
                f"identity vector holds {identity_count} entries, expected {count}"
            )
        identities_present = 0
        for _ in range(count):
            if reader.option_tag():
                identities_present += 1
                for _ in range(7):  # name, url, github_repo, image, discord, description, additional
                    reader.take(reader.vec_len())

        axons = _check_length("axon", reader.vec(lambda: _read_axon(reader)), count)
        if len(axons) != count:
            raise MetagraphDecodeError("axon vector is empty while hotkeys is not")
        active = _check_length("active", reader.vec(reader.boolean), count)
        permits = _check_length("validator_permit", reader.vec(reader.boolean), count)
        for label, values in (("active", active), ("validator_permit", permits)):
            if len(values) != count:
                raise MetagraphDecodeError(
                    f"{label} vector is empty while the hotkey vector is not"
                )
        pruning_score = _check_length("pruning_score", reader.vec(reader.compact), count)
        last_update = _check_length("last_update", reader.vec(reader.compact), count)
        emission = _check_length("emission", reader.vec(reader.compact), count)
        dividends = _check_length("dividends", reader.vec(reader.compact), count)
        incentives = _check_length("incentives", reader.vec(reader.compact), count)
        consensus = _check_length("consensus", reader.vec(reader.compact), count)
        _check_length("trust", reader.vec(reader.compact), count)
        _check_length("rank", reader.vec(reader.compact), count)
        block_at_registration = _check_length(
            "block_at_registration", reader.vec(reader.compact), count
        )
        alpha_stake = _check_length("alpha_stake", reader.vec(reader.compact), count)
        tao_stake = _check_length("tao_stake", reader.vec(reader.compact), count)
        total_stake = _check_length("total_stake", reader.vec(reader.compact), count)
        if len(total_stake) != count:
            raise MetagraphDecodeError("total_stake vector is empty; stake cannot be decoded")
        for _label in ("tao_dividends_per_hotkey", "alpha_dividends_per_hotkey"):
            entries = reader.vec_len()
            if entries != count:
                raise MetagraphDecodeError(
                    f"{_label} vector holds {entries} entries, expected {count}"
                )
            for _ in range(entries):
                reader.fixed(32)
                reader.compact()
        for label in ("collateral_locked", "collateral_min", "collateral_earned"):
            _check_length(label, reader.vec(reader.compact), count)

        if reader.remaining() != 0:
            raise MetagraphDecodeError(
                f"{reader.remaining()} trailing bytes after the last field "
                f"(consumed {reader.offset} of {len(reader.data)})"
            )
    except (ScaleError, UnicodeDecodeError) as exc:
        raise MetagraphDecodeError(f"metagraph payload is not decodable: {exc}") from None

    if netuid < 0 or block <= 0:
        raise MetagraphDecodeError(f"implausible subnet header (netuid {netuid}, block {block})")

    hotkey_ss58 = []
    for raw_hotkey in hotkeys:
        address = ss58_encode(raw_hotkey)
        prefix, account = ss58_decode(address)
        if prefix != 42 or account != raw_hotkey:
            raise MetagraphDecodeError(f"hotkey {address} does not round-trip through SS58")
        hotkey_ss58.append(address)
    if len(set(hotkey_ss58)) != count:
        raise MetagraphDecodeError("hotkeys are not unique within the metagraph")
    coldkey_ss58 = []
    for raw_coldkey in coldkeys:
        address = ss58_encode(raw_coldkey)
        prefix, account = ss58_decode(address)
        if prefix != 42 or account != raw_coldkey:
            raise MetagraphDecodeError(f"coldkey {address} does not round-trip through SS58")
        coldkey_ss58.append(address)

    neurons = []
    for uid in range(count):
        axon_ip, axon_port, axon_type = _axon_endpoint(axons[uid])
        neurons.append(
            Neuron(
                uid=uid,
                hotkey_ss58=hotkey_ss58[uid],
                coldkey_ss58=coldkey_ss58[uid],
                stake_rao=total_stake[uid],
                alpha_stake_rao=alpha_stake[uid] if alpha_stake else 0,
                tao_stake_rao=tao_stake[uid] if tao_stake else 0,
                validator_permit=permits[uid],
                active=active[uid],
                axon_ip=axon_ip,
                axon_port=axon_port,
                axon_type=axon_type,
                emission_rao=emission[uid] if emission else 0,
                dividends=_per_u16(dividends[uid]) if dividends else None,
                incentive=_per_u16(incentives[uid]) if incentives else None,
                consensus=_per_u16(consensus[uid]) if consensus else None,
                last_update=last_update[uid] if last_update else None,
                block_at_registration=(
                    block_at_registration[uid] if block_at_registration else None
                ),
            )
        )
    facts = MetagraphFacts(
        netuid=netuid,
        name=name,
        symbol=symbol,
        block=block,
        tempo=tempo,
        num_uids=num_uids,
        max_uids=max_uids,
        max_validators=max_validators,
        registration_allowed=registration_allowed,
        burn_tao=burn_rao / RAO_PER_TAO,
        identities=identities_present,
    )
    return facts, tuple(neurons)


def decode_metagraph(raw_scale: bytes) -> list[Neuron]:
    """Decode a ``subnetInfo_getMetagraph`` payload into validated neurons."""
    _facts, neurons = decode_metagraph_with_facts(raw_scale)
    return list(neurons)


def decode_neuron_lite(raw_scale: bytes) -> dict:
    """Decode a ``neuronInfo_getNeuronLite`` payload.

    Used only to cross-check a metagraph element against an independent RPC
    call for the same UID at the same block.
    """
    reader = Reader(bytes(raw_scale))
    try:
        tag = reader.u8()
        if tag != FORMAT_TAG:
            raise MetagraphDecodeError(
                f"neuron payload starts with 0x{tag:02x}, expected the 0x01 format tag"
            )
        hotkey = reader.fixed(32)
        coldkey = reader.fixed(32)
        uid = reader.compact()
        netuid = reader.compact()
        active = reader.boolean()
        axon = _read_axon(reader)
        reader.fixed(_PROMETHEUS_LEN)
        stakes = []
        for _ in range(reader.vec_len()):
            reader.fixed(32)
            stakes.append(reader.compact())
        reader.compact()  # rank
        emission = reader.compact()
        reader.compact()  # incentive
        reader.compact()  # consensus
        reader.compact()  # trust
        reader.compact()  # validator_trust
        reader.compact()  # dividends
        last_update = reader.compact()
        permit = reader.boolean()
        reader.compact()  # pruning_score
        if reader.remaining() != 0:
            raise MetagraphDecodeError(
                f"{reader.remaining()} trailing bytes in the neuron payload"
            )
    except (ScaleError, UnicodeDecodeError) as exc:
        raise MetagraphDecodeError(f"neuron payload is not decodable: {exc}") from None
    axon_ip, axon_port, axon_type = _axon_endpoint(axon)
    return {
        "uid": uid,
        "netuid": netuid,
        "hotkey": ss58_encode(hotkey),
        "coldkey": ss58_encode(coldkey),
        "active": active,
        "validator_permit": permit,
        "stake_rao": sum(stakes),
        "emission_rao": emission,
        "last_update": last_update,
        "axon_ip": axon_ip,
        "axon_port": axon_port,
        "axon_type": axon_type,
    }


def compare_neuron(neuron: Neuron, lite: dict) -> list[str]:
    """Return the fields in ``COMPARED_FIELDS`` that disagree with the neuron RPC.

    Stake is excluded on purpose: the metagraph's ``total_stake`` and the neuron
    RPC's stake map are different quantities, and comparing them would either
    fail on a correct decode or tempt a tolerance that hides a real one. Two
    uids whose TAO stake is zero do agree on stake, which is a useful extra
    signal, not a check.
    """
    pairs = {
        "uid": (neuron.uid, lite["uid"]),
        "hotkey": (neuron.hotkey_ss58, lite["hotkey"]),
        "coldkey": (neuron.coldkey_ss58, lite["coldkey"]),
        "active": (neuron.active, lite["active"]),
        "validator_permit": (neuron.validator_permit, lite["validator_permit"]),
        "emission_rao": (neuron.emission_rao, lite["emission_rao"]),
        "last_update": (neuron.last_update, lite["last_update"]),
        "axon_ip": (neuron.axon_ip, lite["axon_ip"]),
        "axon_port": (neuron.axon_port, lite["axon_port"]),
    }
    return [name for name in COMPARED_FIELDS if pairs[name][0] != pairs[name][1]]


# --------------------------------------------------------------------------
# Live fetch
# --------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _default_cross_check_uids(neurons: Sequence[Neuron]) -> list[int]:
    """Two UIDs that are worth re-reading: the largest stake and the last uid."""
    biggest = max(neurons, key=lambda neuron: (neuron.stake_rao, -neuron.uid)).uid
    uids = {biggest, len(neurons) - 1}
    if len(uids) < 2:
        uids.add(0)
    return sorted(uids)


def fetch_metagraph(
    netuid: int,
    network: str = "test",
    *,
    client: RpcClient | None = None,
    endpoint: str | None = None,
    timeout: float = 10.0,
    cross_check: bool = True,
    cross_check_uids: Sequence[int] | None = None,
) -> Snapshot:
    """Fetch, decode and validate one subnet's metagraph.

    Every call is pinned to one block hash: the header gives the height, the
    canonical hash of that height pins the metagraph and the neuron
    cross-checks, so the comparison cannot straddle a block boundary.
    """
    if not isinstance(netuid, int) or netuid < 0:
        raise ValueError("netuid must be a non-negative integer")
    if client is None:
        if endpoint is None:
            try:
                endpoint = ENDPOINTS[network]
            except KeyError:
                raise ValueError(
                    f"unknown network {network!r}; use one of {sorted(ENDPOINTS)}"
                ) from None
        client = RpcClient(endpoint, timeout=timeout)

    header = client.call("chain_getHeader", [])
    if not isinstance(header, dict) or "number" not in header:
        raise ChainError("chain_getHeader returned no block number")
    block_number = int(header["number"], 16)
    block_hash = client.call("chain_getBlockHash", [hex(block_number)])
    if not isinstance(block_hash, str) or not block_hash.startswith("0x"):
        raise ChainError(
            "chain_getBlockHash returned no canonical hash for the header's block; "
            "cannot pin the metagraph to a block"
        )

    raw = client.call("subnetInfo_getMetagraph", [netuid, block_hash])
    if not isinstance(raw, list):
        raise ChainError("subnetInfo_getMetagraph did not return a byte array")
    try:
        raw_scale = bytes(bytearray(raw))
    except (TypeError, ValueError):
        raise ChainError("subnetInfo_getMetagraph returned non-byte values") from None

    facts, neurons = decode_metagraph_with_facts(raw_scale)
    if facts.netuid != netuid:
        raise MetagraphDecodeError(
            f"asked for netuid {netuid} but the payload describes {facts.netuid}"
        )
    if facts.block != block_number:
        raise MetagraphDecodeError(
            f"metagraph block {facts.block} does not match the pinned block {block_number}"
        )

    crosscheck: list[dict] = []
    if cross_check:
        uids = list(cross_check_uids) if cross_check_uids is not None else _default_cross_check_uids(neurons)
        for uid in uids:
            if not 0 <= uid < len(neurons):
                raise ValueError(f"cross-check uid {uid} is outside the metagraph")
            payload = client.call("neuronInfo_getNeuronLite", [netuid, uid, block_hash])
            if not isinstance(payload, list):
                raise ChainError("neuronInfo_getNeuronLite did not return a byte array")
            lite_raw = bytes(bytearray(payload))
            lite = decode_neuron_lite(lite_raw)
            mismatched = compare_neuron(neurons[uid], lite)
            entry = {
                "uid": uid,
                "method": "neuronInfo_getNeuronLite",
                "block_hash": block_hash,
                "payload_b64": base64.b64encode(lite_raw).decode("ascii"),
                "decoded": lite,
                "compared_fields": list(COMPARED_FIELDS),
                "mismatched_fields": mismatched,
                "matched": not mismatched,
                "stake_metagraph_rao": neurons[uid].stake_rao,
                "stake_neuron_rpc_rao": lite["stake_rao"],
            }
            crosscheck.append(entry)
            if mismatched:
                raise MetagraphDecodeError(
                    f"metagraph element {uid} disagrees with neuronInfo_getNeuronLite on "
                    f"{', '.join(mismatched)}; refusing to trust the decode"
                )

    return Snapshot(
        network=network,
        endpoint=client.endpoint,
        netuid=netuid,
        block_number=block_number,
        block_hash=block_hash,
        fetched_at=_utc_now(),
        facts=facts,
        neurons=neurons,
        raw_scale=raw_scale,
        crosscheck=tuple(crosscheck),
    )


# --------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """The answer a policy gives for one authenticated hotkey."""

    allowed: bool
    reason: str
    detail: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "reason": self.reason, "detail": dict(self.detail)}


class MetagraphPolicy:
    """Admit only hotkeys that are registered on the snapshot's subnet.

    ``require_validator_permit`` also demands a validator permit (the modern
    equivalent of the old Axon ``blacklist_fn`` that only served validators),
    and ``min_stake_tao`` puts a stake floor under the decision.

    ``allow_hotkeys`` is a **test overlay**: hotkeys listed there are admitted
    even though they are not on the subnet. It exists so an end-to-end demo can
    use a throwaway key; every decision it produces says so in its detail, and
    it must stay empty in production.
    """

    def __init__(
        self,
        snapshot: Snapshot,
        *,
        require_validator_permit: bool = True,
        min_stake_tao: float = 0.0,
        allow_hotkeys: Sequence[str] = (),
    ):
        if not isinstance(snapshot, Snapshot):
            raise TypeError("MetagraphPolicy needs a Snapshot")
        if min_stake_tao < 0:
            raise ValueError("min_stake_tao must not be negative")
        self.snapshot = snapshot
        self.require_validator_permit = bool(require_validator_permit)
        self.min_stake_tao = float(min_stake_tao)
        self.allow_hotkeys = tuple(allow_hotkeys)
        for hotkey in self.allow_hotkeys:
            if not isinstance(hotkey, str) or not hotkey:
                raise ValueError("allow_hotkeys entries must be nonempty SS58 strings")
            ss58_decode(hotkey)
        self._neurons = {neuron.hotkey_ss58: neuron for neuron in snapshot.neurons}

    def __call__(self, hotkey_ss58: str) -> Decision:
        if hotkey_ss58 in self.allow_hotkeys:
            return Decision(
                True,
                REASON_ALLOWED,
                {
                    "source": "test_overlay",
                    "note": "allow_hotkeys test fixture, not chain state",
                    "netuid": self.snapshot.netuid,
                },
            )
        neuron = self._neurons.get(hotkey_ss58)
        if neuron is None:
            return Decision(
                False,
                REASON_NOT_REGISTERED,
                {
                    "netuid": self.snapshot.netuid,
                    "network": self.snapshot.network,
                    "block_number": self.snapshot.block_number,
                },
            )
        base = {
            "netuid": self.snapshot.netuid,
            "uid": neuron.uid,
            "stake_tao": neuron.stake_tao,
            "validator_permit": neuron.validator_permit,
        }
        if self.require_validator_permit and not neuron.validator_permit:
            return Decision(False, REASON_NO_PERMIT, base)
        if neuron.stake_tao < self.min_stake_tao:
            base["min_stake_tao"] = self.min_stake_tao
            return Decision(False, REASON_STAKE_FLOOR, base)
        return Decision(True, REASON_ALLOWED, base)

    def summary(self) -> str:
        overlay = f", allow_hotkeys overlay={len(self.allow_hotkeys)}" if self.allow_hotkeys else ""
        return (
            f"{self.snapshot.summary()}; require_validator_permit="
            f"{self.require_validator_permit}, min_stake_tao={self.min_stake_tao:g}{overlay}"
        )

    def describe(self) -> dict:
        return {
            "network": self.snapshot.network,
            "netuid": self.snapshot.netuid,
            "block_number": self.snapshot.block_number,
            "neuron_count": self.snapshot.neuron_count,
            "require_validator_permit": self.require_validator_permit,
            "min_stake_tao": self.min_stake_tao,
            "allow_hotkeys": list(self.allow_hotkeys),
        }
