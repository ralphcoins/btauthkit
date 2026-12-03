import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  AuthError,
  InMemoryNonceStore,
  buildPayload,
  isSmallOrderEd25519,
  keypairFromSeed,
  sign,
  verify,
} from "../src/btauth.ts";
import { hexToU8a } from "@polkadot/util";
import { cryptoWaitReady, ed25519Verify, sr25519Verify } from "@polkadot/util-crypto";

await cryptoWaitReady();

const here = dirname(fileURLToPath(import.meta.url));
const vectorsDir = join(here, "..", "..", "src", "btauthkit", "vectors");

const golden = JSON.parse(readFileSync(join(vectorsDir, "golden.json"), "utf8"));
const adversarial = JSON.parse(readFileSync(join(vectorsDir, "adversarial.json"), "utf8"));

const ERROR_CLASSES: Record<string, new (m?: string) => AuthError> = {
  BadSignature: class extends AuthError {},
  WrongReceiver: class extends AuthError {},
  StaleRequest: class extends AuthError {},
  ReplayedRequest: class extends AuthError {},
  MalformedAuth: class extends AuthError {},
};

test("golden ed25519 signature verifies", async () => {
  const v = golden.vectors[0];
  const payload = buildPayload({
    scheme: "ed25519",
    method: golden.method,
    path: golden.path,
    body: new TextEncoder().encode(golden.body),
    nonceNs: BigInt(golden.nonce),
    senderSs58: v.sender_ss58,
    receiverSs58: v.receiver_ss58,
  });
  const ok = ed25519Verify(
    payload,
    hexToU8a(v.signature_hex),
    hexToU8a(v.sender_public_key_hex),
  );
  assert.equal(ok, true);
});

test("golden sr25519 signature verifies", async () => {
  const v = golden.vectors[1];
  const payload = buildPayload({
    scheme: "sr25519",
    method: golden.method,
    path: golden.path,
    body: new TextEncoder().encode(golden.body),
    nonceNs: BigInt(golden.nonce),
    senderSs58: v.sender_ss58,
    receiverSs58: v.receiver_ss58,
  });
  const ok = sr25519Verify(
    payload,
    hexToU8a(v.signature_hex),
    hexToU8a(v.sender_public_key_hex),
  );
  assert.equal(ok, true);
});

test("adversarial vectors verify offline", async () => {
  for (const c of adversarial.cases) {
    const body = Uint8Array.from(Buffer.from(c.body_base64, "base64"));
    let got = "accept";
    const store = new InMemoryNonceStore();
    try {
      if (c.prime_replay) verify(c.headers, body, {
        method: c.method, path: c.path, selfHotkeySs58: adversarial.receiver_ss58,
        expectedCryptoType: c.crypto_type ?? adversarial.crypto_type,
        nowNs: BigInt(adversarial.reference_now_ns), nonceStore: store,
      });
      verify(c.headers, body, {
        method: c.method,
        path: c.path,
        selfHotkeySs58: adversarial.receiver_ss58,
        expectedCryptoType: c.crypto_type ?? adversarial.crypto_type,
        nowNs: BigInt(adversarial.reference_now_ns),
        nonceStore: store,
      });
    } catch (e) {
      got = e instanceof AuthError ? (e as any).constructor.name : e;
    }
    assert.equal(
      got,
      c.expect,
      `case ${c.id}: expected ${c.expect}, got ${got}`,
    );
  }
});

test("sign/verify round-trip with BigInt nonce above MAX_SAFE_INTEGER", async () => {
  const sender = await keypairFromSeed(new Uint8Array(32).map((_, i) => i), "sr25519");
  const receiver = await keypairFromSeed(new Uint8Array(32).map((_, i) => i + 64), "sr25519");
  const nonce = 1752076800000000000n; // > Number.MAX_SAFE_INTEGER
  const headers = sign(sender, {
    method: "POST",
    path: "/generate?stream=false",
    body: new TextEncoder().encode('{"prompt": "hello"}'),
    receiverSs58: receiver.ss58Address,
    nonceNs: nonce,
  });
  const caller = verify(headers, new TextEncoder().encode('{"prompt": "hello"}'), {
    method: "POST",
    path: "/generate?stream=false",
    selfHotkeySs58: receiver.ss58Address,
    expectedCryptoType: "sr25519",
    nowNs: nonce,
  });
  assert.equal(caller.hotkeySs58, sender.ss58Address);
});

test("small-order and non-canonical ed25519 keys are rejected", () => {
  const identity = hexToU8a("0x" + "01" + "00".repeat(31));
  assert.equal(isSmallOrderEd25519(identity), true);
  for (const h of [
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ]) {
    assert.equal(isSmallOrderEd25519(hexToU8a("0x" + h)), true, h);
  }
  const normal = hexToU8a("0x88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee");
  assert.equal(isSmallOrderEd25519(normal), false);
});
