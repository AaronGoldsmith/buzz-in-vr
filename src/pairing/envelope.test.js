// Envelope-level tests: signature/p-tag/peer validation and decrypt failure.

import test from "node:test";
import assert from "node:assert/strict";

import { generateSecretKey, getPublicKey, finalizeEvent } from "nostr-tools/pure";
import { v2 as nip44v2 } from "nostr-tools/nip44";

import { buildPairingEvent, verifyPairingEvent, PAIRING_KIND } from "./envelope.js";
import { hexToBytes } from "./hex.js";

function makePair() {
  const priv = generateSecretKey();
  const pubHex = getPublicKey(priv);
  return { priv, pubHex, pubBytes: hexToBytes(pubHex) };
}

test("envelope: valid round-trip decrypts to sender's plaintext", () => {
  const src = makePair();
  const tgt = makePair();
  const event = buildPairingEvent({
    senderPrivkeyBytes: src.priv,
    recipientPubkeyBytes: tgt.pubBytes,
    plaintext: { type: "offer", version: 1, session_id: "aa".repeat(32) },
  });
  const verdict = verifyPairingEvent({
    event,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex,
  });
  assert.equal(verdict.ok, true);
  assert.equal(verdict.message.type, "offer");
  assert.equal(verdict.message.session_id, "aa".repeat(32));
});

test("envelope: rejects event with tampered signature (bad_signature)", () => {
  const src = makePair();
  const tgt = makePair();
  const event = buildPairingEvent({
    senderPrivkeyBytes: src.priv,
    recipientPubkeyBytes: tgt.pubBytes,
    plaintext: { type: "abort", reason: "test" },
  });
  // Corrupt the signature by XORing the first nibble. Copy fields explicitly
  // to avoid carrying over nostr-tools' `verifiedSymbol` cache marker.
  const first = parseInt(event.sig[0], 16);
  const flipped = (first ^ 0xf).toString(16);
  const tampered = {
    id: event.id,
    pubkey: event.pubkey,
    created_at: event.created_at,
    kind: event.kind,
    tags: event.tags,
    content: event.content,
    sig: flipped + event.sig.slice(1),
  };
  const verdict = verifyPairingEvent({
    event: tampered,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex,
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, "bad_signature");
});

test("envelope: rejects event addressed to a different p tag (wrong_p_tag)", () => {
  const src = makePair();
  const tgt = makePair();
  const other = makePair();
  const event = buildPairingEvent({
    senderPrivkeyBytes: src.priv,
    recipientPubkeyBytes: other.pubBytes, // addressed to `other`, not us
    plaintext: { type: "abort", reason: "misaddressed" },
  });
  const verdict = verifyPairingEvent({
    event,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex,
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, "wrong_p_tag");
});

test("envelope: rejects event from unexpected peer (wrong_peer)", () => {
  const src = makePair();
  const attacker = makePair();
  const tgt = makePair();
  const event = buildPairingEvent({
    senderPrivkeyBytes: attacker.priv, // signed by attacker
    recipientPubkeyBytes: tgt.pubBytes,
    plaintext: { type: "abort", reason: "spoof" },
  });
  const verdict = verifyPairingEvent({
    event,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex, // we're only expecting `src`
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, "wrong_peer");
});

test("envelope: rejects event whose ciphertext was encrypted for someone else (decrypt_failed)", () => {
  const src = makePair();
  const tgt = makePair();
  const wrongRecipient = makePair();

  // Manually build an event whose signature is valid AND whose p tag matches
  // us, but whose ciphertext was encrypted against `wrongRecipient`'s pubkey.
  // The verifier should try to decrypt with our privkey and cleanly fail.
  const convKeyWrong = nip44v2.utils.getConversationKey(src.priv, wrongRecipient.pubHex);
  const ciphertext = nip44v2.encrypt(
    JSON.stringify({ type: "abort", reason: "wrong-key" }),
    convKeyWrong
  );
  const event = finalizeEvent(
    {
      kind: PAIRING_KIND,
      created_at: 0,
      tags: [["p", tgt.pubHex]], // addressed to us so we get past the p-tag check
      content: ciphertext,
    },
    src.priv
  );

  const verdict = verifyPairingEvent({
    event,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex,
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, "decrypt_failed");
});

test("envelope: rejects event whose plaintext is not a known NIP-AB message type", () => {
  const src = makePair();
  const tgt = makePair();
  const convKey = nip44v2.utils.getConversationKey(src.priv, tgt.pubHex);
  const ciphertext = nip44v2.encrypt(JSON.stringify({ type: "malicious" }), convKey);
  const event = finalizeEvent(
    {
      kind: PAIRING_KIND,
      created_at: 0,
      tags: [["p", tgt.pubHex]],
      content: ciphertext,
    },
    src.priv
  );
  const verdict = verifyPairingEvent({
    event,
    ownPrivkeyBytes: tgt.priv,
    ownPubkeyHex: tgt.pubHex,
    expectedPeerPubkeyHex: src.pubHex,
  });
  assert.equal(verdict.ok, false);
  assert.equal(verdict.reason, "bad_plaintext");
});
