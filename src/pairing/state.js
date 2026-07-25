// Target-side NIP-AB v1 pairing state machine (pure).
//
// This module has no timers, no network, no crypto. It consumes:
//   - the initial QR-derived context (session_id, expected peer pubkey, own keys)
//   - already-decrypted messages from envelope.verifyPairingEvent
//   - explicit "user confirmed SAS" and "user consented to import" signals
//   - timeout and abort signals
// …and returns the next action the orchestrator must take, plus a state.
//
// The state ordering below is intentionally strict. The spec (RESEARCH/
// BUZZ_QR_PAIRING_AUTH_TRACE.md §"Handshake sequence" step 5) requires that
// the target must not act on the payload before transcript verification and
// explicit local user consent. That is why PAYLOAD_BUFFERED is a distinct
// state between SAS_CONFIRMED_BY_PEER and COMPLETE.
//
// Duplicates and out-of-order events are silently discarded; they do NOT
// abort the session (per spec, "Invalid and out-of-order events are silently
// discarded"). Only a *protocol violation* the spec calls fatal — SAS
// mismatch, transcript mismatch, decrypt failure of an otherwise-valid event
// — aborts.

import { bytesToHex } from "./hex.js";

export const State = Object.freeze({
  WAITING: "WAITING", // haven't sent offer yet
  OFFER_SENT: "OFFER_SENT", // offer emitted, waiting for peer sas-confirm
  SAS_CONFIRMED_BY_PEER: "SAS_CONFIRMED_BY_PEER", // sas-confirm received, waiting for local user + payload
  PAYLOAD_BUFFERED: "PAYLOAD_BUFFERED", // payload received; blocked on local consent
  COMPLETE: "COMPLETE",
  ABORTED: "ABORTED",
});

export const AbortReason = Object.freeze({
  SAS_MISMATCH: "sas_mismatch",
  USER_DENIED: "user_denied",
  TIMEOUT: "timeout",
  PROTOCOL_ERROR: "protocol_error",
  PEER_ABORT: "peer_abort",
});

export class TargetSession {
  // ctx = {
  //   sessionSecret: Uint8Array(32),
  //   sessionId:     Uint8Array(32),
  //   sourcePubkey:  Uint8Array(32),     // x-only, from QR
  //   targetPubkey:  Uint8Array(32),     // x-only, ours
  //   sasCode:       string(6),
  //   sasInput:      Uint8Array(32),
  //   expectedTranscriptHash: Uint8Array(32),
  //   ecdhShared:    Uint8Array(32),     // caller wipes after passing in
  // }
  constructor(ctx) {
    this.ctx = ctx;
    this.state = State.WAITING;
    this.abortReason = null;
    this.seenEventIds = new Set();
    this.pendingPayload = null; // {payloadType, payload}
    this.userConfirmedSas = false;
  }

  // Called once, immediately after construction, to emit the initial `offer`.
  // Returns the plaintext to encrypt+send.
  buildOffer() {
    if (this.state !== State.WAITING) throw new Error("state: offer already sent");
    this.state = State.OFFER_SENT;
    return {
      type: "offer",
      version: 1,
      session_id: bytesToHex(this.ctx.sessionId),
    };
  }

  // Signal that the local user compared the on-screen SAS and confirmed match.
  // On its own this does not advance state — the target still must receive
  // the peer's sas-confirm (with matching transcript) *and* a payload before
  // requesting import consent.
  markSasConfirmedByUser() {
    if (this.state === State.ABORTED || this.state === State.COMPLETE) return;
    this.userConfirmedSas = true;
  }

  // Signal that the local user rejected the SAS.
  markSasRejectedByUser() {
    return this._abort(AbortReason.SAS_MISMATCH);
  }

  // Ingest a decrypted incoming NIP-AB message. Returns:
  //   {action: "consent_required", payload}   caller must show consent UI
  //   {action: "complete_ready", payload}     caller may emit `complete` + import
  //   {action: "aborted", reason}             session ended in ABORTED
  //   {action: "ignored", reason}             duplicate/out-of-order/etc.
  ingest(message, eventId) {
    if (this.state === State.COMPLETE || this.state === State.ABORTED) {
      return { action: "ignored", reason: "terminal_state" };
    }
    if (this.seenEventIds.has(eventId)) return { action: "ignored", reason: "duplicate" };
    this.seenEventIds.add(eventId);

    switch (message.type) {
      case "offer":
        // Target must never receive an offer; the target sends it.
        return { action: "ignored", reason: "unexpected_offer" };

      case "sas-confirm":
        if (this.state !== State.OFFER_SENT) {
          return { action: "ignored", reason: "sas_confirm_out_of_order" };
        }
        if (!this._transcriptMatches(message.transcript_hash)) {
          return this._abort(AbortReason.SAS_MISMATCH);
        }
        this.state = State.SAS_CONFIRMED_BY_PEER;
        return { action: "await_payload" };

      case "payload":
        if (this.state !== State.SAS_CONFIRMED_BY_PEER) {
          return { action: "ignored", reason: "payload_out_of_order" };
        }
        if (typeof message.payload_type !== "string" || typeof message.payload !== "string") {
          return this._abort(AbortReason.PROTOCOL_ERROR);
        }
        this.pendingPayload = {
          payloadType: message.payload_type,
          payload: message.payload,
        };
        this.state = State.PAYLOAD_BUFFERED;
        if (!this.userConfirmedSas) return { action: "await_user_consent" };
        return { action: "consent_required", payload: this.pendingPayload };

      case "complete":
        // The desktop source sends `complete(success)` after receiving *our*
        // `complete`. Target should not act on peer complete until the local
        // import has finished (that's why our own `markLocallyComplete` is a
        // separate call). Treat it as informational.
        return { action: "ignored", reason: "peer_complete" };

      case "abort":
        return this._abort(AbortReason.PEER_ABORT);

      default:
        return this._abort(AbortReason.PROTOCOL_ERROR);
    }
  }

  // Called when payload has been shown to user and they approved import.
  // Returns the plaintext `complete(success)` to send, or null if not ready.
  approveImport() {
    if (this.state !== State.PAYLOAD_BUFFERED) return null;
    if (!this.userConfirmedSas) return null;
    this.state = State.COMPLETE;
    return { type: "complete", success: true };
  }

  // Called when payload has been shown to user and they denied import.
  denyImport() {
    return this._abort(AbortReason.USER_DENIED);
  }

  // Called when the 120s window elapses.
  handleTimeout() {
    if (this.state === State.COMPLETE || this.state === State.ABORTED) return null;
    return this._abort(AbortReason.TIMEOUT);
  }

  // Convenience: is this session finished (any way)?
  isTerminal() {
    return this.state === State.COMPLETE || this.state === State.ABORTED;
  }

  _abort(reason) {
    this.state = State.ABORTED;
    this.abortReason = reason;
    return { action: "aborted", reason };
  }

  _transcriptMatches(hashHex) {
    if (typeof hashHex !== "string" || hashHex.length !== 64) return false;
    return timingSafeEqualHex(hashHex.toLowerCase(), bytesToHex(this.ctx.expectedTranscriptHash));
  }
}

// Constant-time hex string equality — pairing is one-shot per session, but
// still worth avoiding early-exit on transcript comparison.
function timingSafeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
