// NIP-AB pairing envelope: build/verify signed kind:24134 Nostr events
// whose `content` is a NIP-44 v2 ciphertext of one plaintext message from the
// NIP-AB message vocabulary (offer, sas-confirm, payload, complete, abort).
//
// Verification is split into two phases so we can honour CONSENT_001 —
// "Buffer raw ciphertext when practical; only after verified transcript plus
// explicit local SAS approval may payload processing begin":
//
//   1. verifyEnvelopeOnly()   — envelope-level checks (kind, pubkey shape,
//                                expected peer, recipient p-tag, Schnorr sig).
//                                Never touches the ciphertext.
//   2. decryptPairingEvent()  — NIP-44 v2 decrypt + JSON-parse + message-type
//                                allowlist. Callers must have already accepted
//                                the envelope. Payload events are decrypted
//                                only after both consent gates.
//
// verifyPairingEvent() is a convenience that runs both phases; it exists only
// for message types that must be decrypted at intake (offer, sas-confirm,
// complete, abort). Payload events must use the two-phase split.

import { verifyEvent, finalizeEvent } from "nostr-tools/pure";
import { v2 as nip44v2 } from "nostr-tools/nip44";

import { bytesToHex, hexToBytes } from "./hex.js";

export const PAIRING_KIND = 24134;

// Max NIP-44 v2 ciphertext (base64 of payload+MAC). Rejecting oversized frames
// before decrypt bounds relay-driven work and covers PAYLOAD_001's ciphertext
// side. NIP-44 v2 caps plaintext at 65535 bytes; base64 of a padded frame at
// that ceiling is ~87 KB — 128 KB gives headroom without exposing us to abuse.
export const MAX_CIPHERTEXT_CHARS = 128 * 1024;
// Max decrypted plaintext (bytes). NIP-44 v2 spec ceiling.
export const MAX_PLAINTEXT_BYTES = 65535;

const VALID_TYPES = new Set(["offer", "sas-confirm", "payload", "complete", "abort"]);

function assertMessageShape(msg) {
  if (msg === null || typeof msg !== "object") {
    throw new Error("envelope: plaintext must be a JSON object");
  }
  if (!VALID_TYPES.has(msg.type)) {
    throw new Error(`envelope: unknown message type`);
  }
}

function conversationKey(ownPrivkeyBytes, peerXonlyPubkey) {
  return nip44v2.utils.getConversationKey(ownPrivkeyBytes, bytesToHex(peerXonlyPubkey));
}

// Build a signed kind:24134 event carrying an encrypted plaintext message.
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

// Phase 1: envelope-only validation. No decrypt, no plaintext observation.
// Returns { ok: true } or { ok: false, reason }.
export function verifyEnvelopeOnly({
  event,
  ownPubkeyHex,
  expectedPeerPubkeyHex,
}) {
  if (!event || typeof event !== "object") return fail("bad_event");
  if (event.kind !== PAIRING_KIND) return fail("wrong_kind");
  if (typeof event.pubkey !== "string" || event.pubkey.length !== 64) return fail("bad_pubkey");
  if (event.pubkey !== expectedPeerPubkeyHex) return fail("wrong_peer");
  if (!hasRecipientPTag(event, ownPubkeyHex)) return fail("wrong_p_tag");
  if (typeof event.content !== "string" || event.content.length === 0) return fail("bad_content");
  if (event.content.length > MAX_CIPHERTEXT_CHARS) return fail("ciphertext_too_large");
  try {
    if (!verifyEvent(event)) return fail("bad_signature");
  } catch {
    return fail("bad_signature");
  }
  return { ok: true };
}

// Phase 2: decrypt + JSON parse + type allowlist. Caller MUST have already
// accepted the envelope with verifyEnvelopeOnly() at intake.
// Returns { ok: true, message } or { ok: false, reason }.
export function decryptPairingEvent({
  event,
  ownPrivkeyBytes,
}) {
  let plaintext;
  try {
    const convKey = conversationKey(ownPrivkeyBytes, hexToBytes(event.pubkey));
    plaintext = nip44v2.decrypt(event.content, convKey);
  } catch {
    return fail("decrypt_failed");
  }
  if (typeof plaintext !== "string" || plaintext.length > MAX_PLAINTEXT_BYTES) {
    return fail("plaintext_too_large");
  }
  let message;
  try {
    message = JSON.parse(plaintext);
    assertMessageShape(message);
  } catch {
    return fail("bad_plaintext");
  }
  return { ok: true, message };
}

// Convenience: envelope + decrypt in one call. Only use for message types that
// must be decrypted at intake (never for buffered payloads).
export function verifyPairingEvent({
  event,
  ownPrivkeyBytes,
  ownPubkeyHex,
  expectedPeerPubkeyHex,
}) {
  const envelope = verifyEnvelopeOnly({ event, ownPubkeyHex, expectedPeerPubkeyHex });
  if (!envelope.ok) return envelope;
  return decryptPairingEvent({ event, ownPrivkeyBytes });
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
