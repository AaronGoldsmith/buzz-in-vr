// NIP-AB v1 key derivations.
//
// Ported directly from block-buzz crates/buzz-core/src/pairing/crypto.rs.
// Every constant, salt, and byte order below MUST match that file — the
// derivations bind two devices to the same SAS and transcript, so a mismatch
// silently breaks pairing.
//
//   session_id      = HKDF-SHA256(IKM=session_secret, salt=[],           info="nostr-pair-session-id")
//   sas_input       = HKDF-SHA256(IKM=ecdh_shared,   salt=session_secret, info="nostr-pair-sas-v1")
//   sas_code        = be_u32(sas_input[0..4]) mod 1_000_000              (zero-padded to 6 digits)
//   transcript      = session_id || source_pubkey || target_pubkey || sas_input   (128 bytes)
//   transcript_hash = HKDF-SHA256(IKM=transcript,    salt=session_secret, info="nostr-pair-transcript-v1")

import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";

const INFO_SESSION_ID = new TextEncoder().encode("nostr-pair-session-id");
const INFO_SAS = new TextEncoder().encode("nostr-pair-sas-v1");
const INFO_TRANSCRIPT = new TextEncoder().encode("nostr-pair-transcript-v1");

function hkdf32(salt, ikm, info) {
  return hkdf(sha256, ikm, salt, info, 32);
}

export function deriveSessionId(sessionSecret) {
  return hkdf32(new Uint8Array(0), sessionSecret, INFO_SESSION_ID);
}

export function deriveSas(ecdhShared, sessionSecret) {
  const sasInput = hkdf32(sessionSecret, ecdhShared, INFO_SAS);
  const codeInt =
    ((sasInput[0] << 24) >>> 0) +
    ((sasInput[1] << 16) >>> 0) +
    ((sasInput[2] << 8) >>> 0) +
    (sasInput[3] >>> 0);
  const sasCode = (codeInt >>> 0) % 1_000_000;
  return { sasCode, sasInput };
}

export function formatSas(sasCode) {
  return String(sasCode).padStart(6, "0");
}

export function deriveTranscriptHash({ sessionId, sourcePubkey, targetPubkey, sasInput, sessionSecret }) {
  if (sessionId.length !== 32) throw new Error("transcript: session_id must be 32 bytes");
  if (sourcePubkey.length !== 32) throw new Error("transcript: source_pubkey must be 32 bytes (x-only)");
  if (targetPubkey.length !== 32) throw new Error("transcript: target_pubkey must be 32 bytes (x-only)");
  if (sasInput.length !== 32) throw new Error("transcript: sas_input must be 32 bytes");
  const transcript = new Uint8Array(128);
  transcript.set(sessionId, 0);
  transcript.set(sourcePubkey, 32);
  transcript.set(targetPubkey, 64);
  transcript.set(sasInput, 96);
  return hkdf32(sessionSecret, transcript, INFO_TRANSCRIPT);
}
