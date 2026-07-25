// NIP-AB pairing envelope: build and verify signed kind:24134 Nostr events
// whose `content` is a NIP-44 v2 ciphertext of one plaintext message from the
// NIP-AB message vocabulary (offer, sas-confirm, payload, complete, abort).
//
// Spec (RESEARCH/BUZZ_QR_PAIRING_AUTH_TRACE.md §"Signature and encryption envelope"):
//   {
//     "kind": 24134,
//     "pubkey": "<sender ephemeral pubkey>",
//     "created_at": 0,
//     "tags": [["p", "<recipient ephemeral pubkey>"]],
//     "content": "<NIP-44 v2 ciphertext>",
//     "sig": "<BIP-340 Schnorr signature>"
//   }
//
// Nothing in this file talks to a relay or persists secrets — it only
// serializes, encrypts, signs, verifies, and decrypts a single event.

import { finalizeEvent, verifyEvent } from "nostr-tools/pure";
import { v2 as nip44v2 } from "nostr-tools/nip44";

import { bytesToHex, hexToBytes } from "./hex.js";

export const PAIRING_KIND = 24134;

const VALID_TYPES = new Set(["offer", "sas-confirm", "payload", "complete", "abort"]);

// Sanity check: reject plaintext that is not one of the five NIP-AB message
// shapes. This is a *format* check; state ordering is enforced elsewhere in
// state.js.
function assertMessageShape(msg) {
  if (msg === null || typeof msg !== "object") {
    throw new Error("envelope: plaintext must be a JSON object");
  }
  if (!VALID_TYPES.has(msg.type)) {
    throw new Error(`envelope: unknown message type ${JSON.stringify(msg.type)}`);
  }
}

function conversationKey(ownPrivkeyBytes, peerXonlyPubkey) {
  // nostr-tools' NIP-44 v2 takes privkey bytes and pubkey hex.
  return nip44v2.utils.getConversationKey(ownPrivkeyBytes, bytesToHex(peerXonlyPubkey));
}

// Build a signed kind:24134 event carrying an encrypted plaintext message
// addressed to `recipientPubkeyBytes` (32-byte x-only).
export function buildPairingEvent({
  senderPrivkeyBytes,
  recipientPubkeyBytes,
  plaintext,
  createdAt = 0,
}) {
  assertMessageShape(plaintext);
  const convKey = conversationKey(senderPrivkeyBytes, recipientPubkeyBytes);
  const ciphertext = nip44v2.encrypt(JSON.stringify(plaintext), convKey);
  return finalizeEvent(
    {
      kind: PAIRING_KIND,
      created_at: createdAt,
      tags: [["p", bytesToHex(recipientPubkeyBytes)]],
      content: ciphertext,
    },
    senderPrivkeyBytes
  );
}

// Verify a received kind:24134 event and return its decrypted plaintext.
// Every check the spec calls out ("verify the Nostr ID/signature, recipient
// `p` tag, expected peer pubkey, NIP-44 v2 ciphertext …") happens here.
//
// Returns `{ ok: true, message }` on success, `{ ok: false, reason }` on any
// failure. Callers must not throw or bubble raw crypto errors — malformed
// events are silently discarded per spec.
export function verifyPairingEvent({
  event,
  ownPrivkeyBytes,
  ownPubkeyHex,
  expectedPeerPubkeyHex,
}) {
  if (!event || typeof event !== "object") return fail("bad_event");
  if (event.kind !== PAIRING_KIND) return fail("wrong_kind");
  if (typeof event.pubkey !== "string" || event.pubkey.length !== 64) return fail("bad_pubkey");
  if (event.pubkey !== expectedPeerPubkeyHex) return fail("wrong_peer");
  if (!hasRecipientPTag(event, ownPubkeyHex)) return fail("wrong_p_tag");

  try {
    if (!verifyEvent(event)) return fail("bad_signature");
  } catch {
    return fail("bad_signature");
  }

  let plaintext;
  try {
    const convKey = conversationKey(ownPrivkeyBytes, hexToBytes(event.pubkey));
    plaintext = nip44v2.decrypt(event.content, convKey);
  } catch {
    return fail("decrypt_failed");
  }

  let message;
  try {
    message = JSON.parse(plaintext);
    assertMessageShape(message);
  } catch (e) {
    return fail("bad_plaintext");
  }

  return { ok: true, message };
}

function hasRecipientPTag(event, ownPubkeyHex) {
  if (!Array.isArray(event.tags)) return false;
  for (const tag of event.tags) {
    if (Array.isArray(tag) && tag[0] === "p" && tag[1] === ownPubkeyHex) return true;
  }
  return false;
}

function fail(reason) {
  return { ok: false, reason };
}
