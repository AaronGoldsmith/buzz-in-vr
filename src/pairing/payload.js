// Payload-shape and Buzz-custom-contract validation (task_11 PAYLOAD_001 and
// PAYLOAD_002). Runs ONLY after transcript verification and explicit local SAS
// approval — never on unverified/pre-consent input.
//
// The rules mirror block-buzz mobile/lib/features/pairing/pairing_provider.dart
// §448-488: only payload_type "custom" is accepted, the payload string parses
// to a JSON object with { relayUrl, pubkey, nsec }, relayUrl must be wss://
// (safe policy), pubkey is 64 lowercase hex matching the pubkey derived from
// nsec, nsec is a bech32 nsec1... encoding a 32-byte secret.
//
// This module intentionally raises no exceptions — every failure is a typed
// verdict so callers can send `complete(success=false)` cleanly.

import { getPublicKey } from "nostr-tools/pure";
import * as nip19 from "nostr-tools/nip19";

const HEX64 = /^[0-9a-f]{64}$/;
const ALLOWED_PAYLOAD_TYPES = new Set(["custom"]);

// Validate the outer NIP-AB payload message (already decrypted plaintext).
// Returns { ok: true, value: { payloadType, payloadString } } or
// { ok: false, reason }.
export function validatePayloadOuter(message) {
  if (!message || typeof message !== "object") return fail("bad_payload_message");
  if (message.type !== "payload") return fail("wrong_type");
  if (typeof message.payload_type !== "string") return fail("bad_payload_type");
  if (!ALLOWED_PAYLOAD_TYPES.has(message.payload_type)) return fail("unknown_payload_type");
  if (typeof message.payload !== "string") return fail("bad_payload_string");
  return {
    ok: true,
    value: { payloadType: message.payload_type, payloadString: message.payload },
  };
}

// Validate a Buzz custom payload JSON string. On success, returns
// { ok: true, value: { relayUrl, pubkey, nsec, privkeyBytes } }.
export function validateBuzzCustomPayload(payloadString) {
  if (typeof payloadString !== "string") return fail("bad_payload_string");
  let obj;
  try {
    obj = JSON.parse(payloadString);
  } catch {
    return fail("bad_json");
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return fail("bad_json_shape");

  const { relayUrl, pubkey, nsec } = obj;
  if (typeof relayUrl !== "string" || relayUrl.length === 0) return fail("missing_relay_url");
  if (!isSafeRelayUrl(relayUrl)) return fail("unsafe_relay_url");
  if (typeof pubkey !== "string" || !HEX64.test(pubkey)) return fail("bad_pubkey");
  if (typeof nsec !== "string" || nsec.length === 0) return fail("missing_nsec");

  let decoded;
  try {
    decoded = nip19.decode(nsec);
  } catch {
    return fail("bad_nsec");
  }
  if (!decoded || decoded.type !== "nsec" || !(decoded.data instanceof Uint8Array)) {
    return fail("bad_nsec");
  }
  const privkeyBytes = decoded.data;
  if (privkeyBytes.length !== 32) return fail("bad_nsec_length");

  let derivedPubkey;
  try {
    derivedPubkey = getPublicKey(privkeyBytes);
  } catch {
    return fail("bad_nsec_derive");
  }
  if (derivedPubkey !== pubkey) return fail("nsec_pubkey_mismatch");

  return {
    ok: true,
    value: { relayUrl, pubkey, nsec, privkeyBytes },
  };
}

// Relay-URL safety policy. We accept wss:// only — never plain ws://, and
// never javascript:/data:/file:/http(s):. Also reject non-URL strings.
export function isSafeRelayUrl(url) {
  if (typeof url !== "string" || url.length === 0 || url.length > 2048) return false;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "wss:") return false;
  if (!parsed.hostname || parsed.hostname.length === 0) return false;
  return true;
}

function fail(reason) {
  return { ok: false, reason };
}
