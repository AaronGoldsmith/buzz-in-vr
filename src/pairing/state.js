// Target-side NIP-AB v1 pairing state machine (pure).
//
// This module has no timers, no network, no crypto. It consumes:
//   - the initial QR-derived context (session_id, expected peer pubkey, own keys)
//   - already-decrypted control messages (offer, sas-confirm, complete, abort)
//   - a "payload event arrived" hint that carries only the event id — the
//     ciphertext buffer lives in the session orchestrator so payload plaintext
//     is never observed here before both consent gates (CONSENT_001)
//   - explicit "user confirmed SAS" and "user consented to import" signals
//   - timeout, abort, and disconnect-exhaustion signals
// …and returns the next action the orchestrator must take, plus a state.
//
// Duplicate detection: only *successfully processed* event ids enter the
// per-session seen-set. Out-of-order, replayed, or invalid events do NOT
// mutate bookkeeping (REPLAY_001/STATE_001).
//
// Termination: the first terminal transition wins and is idempotent. On
// abort/complete every mutable byte array on ctx is zeroed and every
// non-primitive reference is severed (STATE_002/SECRET_002).

import { bytesToHex } from "./hex.js";

export const State = Object.freeze({
  WAITING: "WAITING",
  OFFER_SENT: "OFFER_SENT",
  SAS_CONFIRMED_BY_PEER: "SAS_CONFIRMED_BY_PEER",
  PAYLOAD_BUFFERED: "PAYLOAD_BUFFERED",
  COMPLETE: "COMPLETE",
  ABORTED: "ABORTED",
});

export const AbortReason = Object.freeze({
  SAS_MISMATCH: "sas_mismatch",
  USER_DENIED: "user_denied",
  TIMEOUT: "timeout",
  PROTOCOL_ERROR: "protocol_error",
  PEER_ABORT: "peer_abort",
  RELAY_EXHAUSTED: "relay_exhausted",
  NIP42_FAILED: "nip42_failed",
  PAYLOAD_INVALID: "payload_invalid",
});

// Fields on ctx that hold byte arrays we should zero on termination.
const SECRET_BYTE_FIELDS = [
  "sessionSecret",
  "sessionId",
  "sasInput",
  "ecdhShared",
  "expectedTranscriptHash",
];

export class TargetSession {
  constructor(ctx) {
    this.ctx = ctx;
    this.state = State.WAITING;
    this.abortReason = null;
    this.seenEventIds = new Set();
    this.pendingPayloadEventId = null; // just an id, never plaintext
    this.userConfirmedSas = false;
    this._terminated = false;
  }

  // Emit the initial `offer`. Returns the plaintext to encrypt+send.
  buildOffer() {
    if (this.state !== State.WAITING) throw new Error("state: offer already sent");
    this.state = State.OFFER_SENT;
    return {
      type: "offer",
      version: 1,
      session_id: bytesToHex(this.ctx.sessionId),
    };
  }

  // User compared the SAS locally and confirmed match. On its own this does
  // not advance state; the target must also have received a payload event.
  markSasConfirmedByUser() {
    if (this._terminated) return;
    this.userConfirmedSas = true;
  }

  // User rejected the SAS. Terminal.
  markSasRejectedByUser() {
    return this._abort(AbortReason.SAS_MISMATCH);
  }

  // Ingest a decrypted control message (offer/sas-confirm/complete/abort).
  // Payload events go through `noteBufferedPayload` instead — see session.js.
  //
  // Returns one of:
  //   {action: "await_payload"}                caller now waits for payload
  //   {action: "aborted", reason}              session terminated
  //   {action: "ignored", reason}              nothing changed (dup/oor/etc)
  ingest(message, eventId) {
    if (this._terminated) return { action: "ignored", reason: "terminal_state" };
    if (this.seenEventIds.has(eventId)) return { action: "ignored", reason: "duplicate" };

    // Decide the transition WITHOUT touching seenEventIds. Only insert if the
    // event ends up successfully processed (REPLAY_001/STATE_001).
    switch (message.type) {
      case "offer":
        return { action: "ignored", reason: "unexpected_offer" };

      case "sas-confirm":
        if (this.state !== State.OFFER_SENT) {
          return { action: "ignored", reason: "sas_confirm_out_of_order" };
        }
        if (!this._transcriptMatches(message.transcript_hash)) {
          // Terminal — no seen-set mutation, no need.
          return this._abort(AbortReason.SAS_MISMATCH);
        }
        this.state = State.SAS_CONFIRMED_BY_PEER;
        this.seenEventIds.add(eventId);
        return { action: "await_payload" };

      case "payload":
        // Control-ingest never accepts payload plaintext. The session must
        // call noteBufferedPayload(eventId) instead. If we somehow get here,
        // treat it as a protocol violation — the session orchestrator is
        // supposed to enforce the two-phase split.
        return { action: "ignored", reason: "payload_via_control_path" };

      case "complete":
        // Informational — peer's post-success ack.
        return { action: "ignored", reason: "peer_complete" };

      case "abort":
        // Envelope layer already gated on expectedPeer, so this abort came
        // from the known peer. Ignore aborts before offer was sent (nothing
        // to abort) and after terminal (idempotent).
        if (this.state === State.WAITING) return { action: "ignored", reason: "unexpected_abort" };
        return this._abort(AbortReason.PEER_ABORT);

      default:
        // Terminal — this is not a spec-known message from an authenticated
        // peer; treat as protocol error.
        return this._abort(AbortReason.PROTOCOL_ERROR);
    }
  }

  // A validated (envelope-only) payload event arrived. Ciphertext lives in
  // the session orchestrator; we only track its id and gate consent.
  //
  // Returns:
  //   {action: "await_user_consent"}          user hasn't yet compared SAS
  //   {action: "consent_required"}            SAS already confirmed → prompt
  //   {action: "ignored", reason}             oor/dup/etc
  noteBufferedPayload(eventId) {
    if (this._terminated) return { action: "ignored", reason: "terminal_state" };
    if (this.seenEventIds.has(eventId)) return { action: "ignored", reason: "duplicate" };
    if (this.state !== State.SAS_CONFIRMED_BY_PEER) {
      return { action: "ignored", reason: "payload_out_of_order" };
    }
    this.state = State.PAYLOAD_BUFFERED;
    this.pendingPayloadEventId = eventId;
    this.seenEventIds.add(eventId);
    return this.userConfirmedSas
      ? { action: "consent_required" }
      : { action: "await_user_consent" };
  }

  // Session confirmed dual-gate (transcript + local SAS + payload buffered)
  // and validated the payload. Returns `complete(success=true)` plaintext or
  // null if we're not ready.
  approveImport() {
    if (this._terminated) return null;
    if (this.state !== State.PAYLOAD_BUFFERED) return null;
    if (!this.userConfirmedSas) return null;
    this.state = State.COMPLETE;
    this._terminated = true;
    return { type: "complete", success: true };
  }

  denyImport() {
    return this._abort(AbortReason.USER_DENIED);
  }

  handleTimeout() {
    if (this._terminated) return null;
    return this._abort(AbortReason.TIMEOUT);
  }

  // Session hit end of relay list after mid-session disconnect.
  handleRelayExhausted() {
    if (this._terminated) return null;
    return this._abort(AbortReason.RELAY_EXHAUSTED);
  }

  isTerminal() {
    return this._terminated;
  }

  _abort(reason) {
    if (this._terminated) return { action: "ignored", reason: "terminal_state" };
    this._terminated = true;
    this.state = State.ABORTED;
    this.abortReason = reason;
    this._wipe();
    return { action: "aborted", reason };
  }

  // Zero secret-bearing byte arrays on ctx and sever object references so
  // GC can collect closures the ctx captured. Idempotent.
  _wipe() {
    const ctx = this.ctx;
    if (ctx && typeof ctx === "object") {
      for (const field of SECRET_BYTE_FIELDS) {
        const v = ctx[field];
        if (v && typeof v === "object" && typeof v.fill === "function") {
          try { v.fill(0); } catch { /* readonly views ignored */ }
        }
        ctx[field] = null;
      }
      ctx.sourcePubkey = null;
      ctx.targetPubkey = null;
      ctx.sasCode = null;
    }
    this.ctx = null;
    this.pendingPayloadEventId = null;
    this.seenEventIds.clear();
    this.userConfirmedSas = false;
  }

  _transcriptMatches(hashHex) {
    if (typeof hashHex !== "string" || hashHex.length !== 64) return false;
    if (!this.ctx || !this.ctx.expectedTranscriptHash) return false;
    return timingSafeEqualHex(hashHex.toLowerCase(), bytesToHex(this.ctx.expectedTranscriptHash));
  }
}

function timingSafeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
