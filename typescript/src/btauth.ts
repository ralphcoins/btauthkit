import {
  cryptoWaitReady,
  decodeAddress,
  ed25519PairFromSeed,
  ed25519Sign,
  ed25519Verify,
  encodeAddress,
  sr25519PairFromSeed,
  sr25519Sign,
  sr25519Verify,
} from "@polkadot/util-crypto";
import { stringToU8a, u8aToHex, hexToU8a } from "@polkadot/util";
import { createHash } from "node:crypto";

export type CryptoType = "sr25519" | "ed25519";

export interface Keypair {
  cryptoType: CryptoType;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  ss58Address: string;
  sign(message: Uint8Array): Uint8Array;
}

export class AuthError extends Error {}
export class MalformedAuth extends AuthError {}
export class WrongReceiver extends AuthError {}
export class StaleRequest extends AuthError {}
export class ReplayedRequest extends AuthError {}
export class BadSignature extends AuthError {}

export interface Caller {
  hotkeySs58: string;
  nonceNs: bigint;
  cryptoType: CryptoType;
}

const PROTOCOL = "btauth/1";
const NO_RECEIVER = "-";

const SMALL_ORDER: string[] = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

export function isSmallOrderEd25519(publicKey: Uint8Array): boolean {
  if (publicKey.length !== 32) return false;
  for (const enc of SMALL_ORDER) {
    const e = hexToU8a(enc);
    let match = true;
    for (let i = 0; i < 31; i++) if (publicKey[i] !== e[i]) match = false;
    if ((publicKey[31] & 0x7f) !== (e[31] & 0x7f)) match = false;
    if (match) return true;
  }
  // Non-canonical encodings of the same points (y >= p).
  let y = 0n;
  for (let i = 0; i < 32; i++) y |= BigInt(publicKey[i]) << BigInt(8 * i);
  y &= (1n << 255n) - 1n;
  if (y >= (1n << 255n) - 19n) return true;
  return false;
}

export async function generateKeypair(cryptoType: CryptoType): Promise<Keypair> {
  await cryptoWaitReady();
  const seed = crypto.getRandomValues(new Uint8Array(32));
  return keypairFromSeed(seed, cryptoType);
}

export async function keypairFromSeed(seed: Uint8Array, cryptoType: CryptoType): Promise<Keypair> {
  await cryptoWaitReady();
  if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  if (cryptoType === "sr25519") {
    const pair = sr25519PairFromSeed(seed);
    const publicKey = pair.publicKey;
    return {
      cryptoType,
      publicKey,
      secretKey: pair.secretKey,
      ss58Address: encodeAddress(publicKey, 42),
      sign: (m) => sr25519Sign(m, pair),
    };
  }
  const pair = ed25519PairFromSeed(seed);
  const publicKey = pair.publicKey;
  return {
    cryptoType,
    publicKey,
    secretKey: pair.secretKey,
    ss58Address: encodeAddress(publicKey, 42),
    sign: (m) => ed25519Sign(m, pair),
  };
}

function bodyHash(body: Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

export function buildPayload(args: {
  scheme: CryptoType;
  method: string;
  path: string;
  body: Uint8Array;
  nonceNs: bigint;
  senderSs58: string;
  receiverSs58: string | null;
}): Uint8Array {
  const lines = [
    PROTOCOL,
    args.scheme,
    args.method.toUpperCase(),
    args.path,
    bodyHash(args.body),
    args.nonceNs.toString(),
    args.senderSs58,
    args.receiverSs58 ?? NO_RECEIVER,
  ];
  return stringToU8a(lines.join("\n"));
}

export function sign(
  key: Keypair,
  args: {
    method: string;
    path: string;
    body?: Uint8Array;
    receiverSs58?: string | null;
    nonceNs?: bigint;
  },
): Record<string, string> {
  const nonce = args.nonceNs ?? nextNonce();
  const payload = buildPayload({
    scheme: key.cryptoType,
    method: args.method,
    path: args.path,
    body: args.body ?? new Uint8Array(),
    nonceNs: nonce,
    senderSs58: key.ss58Address,
    receiverSs58: args.receiverSs58 ?? null,
  });
  const signature = key.sign(payload);
  const headers: Record<string, string> = {
    "X-Bittensor-Version": "1",
    "X-Bittensor-Hotkey": key.ss58Address,
    "X-Bittensor-Nonce": nonce.toString(),
    "X-Bittensor-Signature": u8aToHex(signature),
  };
  if (key.cryptoType === "ed25519") headers["X-Bittensor-Crypto"] = "ed25519";
  if (args.receiverSs58 != null) headers["X-Bittensor-Receiver"] = args.receiverSs58;
  return headers;
}

let previousNonce = 0n;
function nextNonce(): bigint {
  const now = BigInt(Date.now()) * 1_000_000n;
  previousNonce = now > previousNonce ? now : previousNonce + 1n;
  return previousNonce;
}

export function verify(
  headers: Record<string, string>,
  body: Uint8Array,
  args: {
    method: string;
    path: string;
    selfHotkeySs58: string;
    expectedCryptoType?: CryptoType;
    maxAgeSeconds?: number;
    allowedSkewSeconds?: number;
    requireReceiver?: boolean;
    nonceStore?: NonceStore;
    nowNs?: bigint;
  },
): Caller {
  const maxAge = args.maxAgeSeconds ?? 10;
  const skew = args.allowedSkewSeconds ?? 2;
  const requireReceiver = args.requireReceiver ?? true;
  const now = args.nowNs ?? BigInt(Date.now()) * 1_000_000n;

  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = String(v);

  const version = lower["x-bittensor-version"];
  if (version !== "1") throw new MalformedAuth("missing or unsupported version");
  const sender = lower["x-bittensor-hotkey"];
  if (!sender || sender.length > 64) throw new MalformedAuth("missing or oversized hotkey");
  const rawNonce = lower["x-bittensor-nonce"];
  if (rawNonce == null || !/^[0-9]{1,32}$/.test(rawNonce)) throw new MalformedAuth("invalid nonce");
  let nonce: bigint;
  try {
    nonce = BigInt(rawNonce);
  } catch {
    throw new MalformedAuth("nonce is not a decimal integer");
  }
  if (nonce < 0n) throw new MalformedAuth("negative nonce");

  const cryptoHeader = lower["x-bittensor-crypto"];
  if (body.length > 10 * 1024 * 1024) throw new MalformedAuth("body exceeds 10 MiB limit");
  if (cryptoHeader != null && cryptoHeader.length > 32) throw new MalformedAuth("oversized crypto header");
  let scheme: CryptoType;
  if (cryptoHeader == null) scheme = "sr25519";
  else if (cryptoHeader === "ed25519") scheme = "ed25519";
  else if (cryptoHeader === "hashed" || cryptoHeader === "hashed-ed25519")
    throw new BadSignature("hashed keys are not supported");
  else throw new MalformedAuth("unknown crypto header");

  const trusted = args.expectedCryptoType;
  if (trusted != null && trusted !== scheme)
    throw new BadSignature("declared scheme does not match the trusted sender scheme");
  if (trusted == null) throw new BadSignature("no trusted crypto type supplied");

  const rawSignature = lower["x-bittensor-signature"];
  if (rawSignature == null) throw new MalformedAuth("missing signature");
  if (!/^0x[0-9a-f]{128}$/.test(rawSignature)) throw new MalformedAuth("signature is not 0x + 64-byte hex");
  const signature = hexToU8a(rawSignature);

  const receiver = lower["x-bittensor-receiver"];
  if (receiver != null && receiver.length > 64) throw new MalformedAuth("oversized receiver");
  if (receiver == null) {
    if (requireReceiver) throw new WrongReceiver("missing receiver");
  } else if (receiver !== args.selfHotkeySs58) {
    throw new WrongReceiver("request was signed for a different receiving hotkey");
  }

  if (now - nonce > BigInt(Math.floor(maxAge * 1e9)))
    throw new StaleRequest("nonce is older than the freshness window");
  if (nonce - now > BigInt(Math.floor(skew * 1e9)))
    throw new StaleRequest("nonce is more than the allowed skew in the future");

  let publicKey: Uint8Array;
  try {
    publicKey = decodeAddress(sender);
  } catch {
    throw new MalformedAuth("invalid hotkey address");
  }

  const payload = buildPayload({
    scheme,
    method: args.method,
    path: args.path,
    body,
    nonceNs: nonce,
    senderSs58: sender,
    receiverSs58: receiver ?? null,
  });

  let valid = false;
  try {
    if (scheme === "ed25519") {
      if (isSmallOrderEd25519(publicKey)) valid = false;
      else valid = ed25519Verify(payload, signature, publicKey);
    } else {
      valid = sr25519Verify(payload, signature, publicKey);
    }
  } catch {
    throw new BadSignature("signature verification failed");
  }
  if (!valid) throw new BadSignature("signature verification failed");

  const store = args.nonceStore ?? defaultStore;
  if (!store.checkAndStore(sender, nonce)) throw new ReplayedRequest("nonce already accepted");

  return { hotkeySs58: sender, nonceNs: nonce, cryptoType: scheme };
}

export interface NonceStore {
  checkAndStore(hotkeySs58: string, nonceNs: bigint): boolean;
}

export class InMemoryNonceStore implements NonceStore {
  private seen = new Map<string, number>();
  private expiry: Array<[number, string]> = [];
  private head = 0;
  checkAndStore(hotkeySs58: string, nonceNs: bigint): boolean {
    const now = performance.now();
    while (this.head < this.expiry.length && this.expiry[this.head][0] <= now) {
      this.seen.delete(this.expiry[this.head++][1]);
    }
    if (this.head > 1024 && this.head * 2 > this.expiry.length) {
      this.expiry = this.expiry.slice(this.head);
      this.head = 0;
    }
    const key = `${hotkeySs58}:${nonceNs.toString()}`;
    if (this.seen.has(key)) return false;
    this.seen.set(key, now + 60000);
    this.expiry.push([now + 60000, key]);
    return true;
  }
}

const defaultStore = new InMemoryNonceStore();
