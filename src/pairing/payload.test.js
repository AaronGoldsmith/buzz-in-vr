import test from "node:test";
import assert from "node:assert/strict";

import { generateSecretKey, getPublicKey } from "nostr-tools/pure";
import * as nip19 from "nostr-tools/nip19";

import {
  validatePayloadOuter,
  validateBuzzCustomPayload,
  isSafeRelayUrl,
} from "./payload.js";

function makeThrowawayKeypair() {
  const priv = generateSecretKey();
  const pub = getPublicKey(priv);
  const nsec = nip19.nsecEncode(priv);
  return { priv, pub, nsec };
}

test("validatePayloadOuter: accepts a well-formed payload message", () => {
  const kp = makeThrowawayKeypair();
  const r = validatePayloadOuter({
    type: "payload",
    payload_type: "custom",
    payload: JSON.stringify({ relayUrl: "wss://relay.example", pubkey: kp.pub, nsec: kp.nsec }),
  });
  assert.equal(r.ok, true);
  assert.equal(r.value.payloadType, "custom");
});

test("validatePayloadOuter: rejects unknown payload_type (PAYLOAD_001)", () => {
  const r = validatePayloadOuter({ type: "payload", payload_type: "malicious", payload: "{}" });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "unknown_payload_type");
});

test("validatePayloadOuter: rejects non-string payload", () => {
  const r = validatePayloadOuter({ type: "payload", payload_type: "custom", payload: 42 });
  assert.equal(r.ok, false);
  assert.equal(r.reason, "bad_payload_string");
});

test("validatePayloadOuter: rejects wrong outer type", () => {
  const r = validatePayloadOuter({ type: "offer", payload_type: "custom", payload: "{}" });
  assert.equal(r.ok, false);
});

test("validateBuzzCustomPayload: happy path", () => {
  const kp = makeThrowawayKeypair();
  const r = validateBuzzCustomPayload(
    JSON.stringify({ relayUrl: "wss://relay.example", pubkey: kp.pub, nsec: kp.nsec })
  );
  assert.equal(r.ok, true);
  assert.equal(r.value.pubkey, kp.pub);
  assert.equal(r.value.nsec, kp.nsec);
  assert.equal(r.value.privkeyBytes.length, 32);
});

test("validateBuzzCustomPayload: rejects nsec that does not match pubkey (PAYLOAD_002)", () => {
  const a = makeThrowawayKeypair();
  const b = makeThrowawayKeypair();
  const r = validateBuzzCustomPayload(
    JSON.stringify({ relayUrl: "wss://relay.example", pubkey: a.pub, nsec: b.nsec })
  );
  assert.equal(r.ok, false);
  assert.equal(r.reason, "nsec_pubkey_mismatch");
});

test("validateBuzzCustomPayload: rejects unsafe relay URL scheme", () => {
  const kp = makeThrowawayKeypair();
  for (const bad of [
    "http://relay.example",
    "ws://relay.example",
    "javascript:alert(1)",
    "data:text/plain,evil",
    "file:///etc/passwd",
    "not a url",
    "",
  ]) {
    const r = validateBuzzCustomPayload(
      JSON.stringify({ relayUrl: bad, pubkey: kp.pub, nsec: kp.nsec })
    );
    assert.equal(r.ok, false, `expected rejection for ${bad}`);
  }
});

test("validateBuzzCustomPayload: rejects missing fields", () => {
  const kp = makeThrowawayKeypair();
  const missingRelay = validateBuzzCustomPayload(JSON.stringify({ pubkey: kp.pub, nsec: kp.nsec }));
  assert.equal(missingRelay.ok, false);

  const missingNsec = validateBuzzCustomPayload(
    JSON.stringify({ relayUrl: "wss://x", pubkey: kp.pub })
  );
  assert.equal(missingNsec.ok, false);
  assert.equal(missingNsec.reason, "missing_nsec");

  const badPubkey = validateBuzzCustomPayload(
    JSON.stringify({ relayUrl: "wss://x", pubkey: "not-hex", nsec: kp.nsec })
  );
  assert.equal(badPubkey.ok, false);
});

test("validateBuzzCustomPayload: rejects non-JSON string", () => {
  const r = validateBuzzCustomPayload("this is not json");
  assert.equal(r.ok, false);
  assert.equal(r.reason, "bad_json");
});

test("isSafeRelayUrl: only wss:// with a hostname", () => {
  assert.equal(isSafeRelayUrl("wss://relay.example"), true);
  assert.equal(isSafeRelayUrl("wss://relay.example/nostr"), true);
  assert.equal(isSafeRelayUrl("ws://relay.example"), false);
  assert.equal(isSafeRelayUrl("https://relay.example"), false);
  assert.equal(isSafeRelayUrl("wss://"), false);
});
