// Pure state-machine tests. No crypto, no network, no timers.
//
// In the two-phase design, payload EVENTS enter through noteBufferedPayload
// (only an event id is tracked). Control messages (offer, sas-confirm,
// complete, abort) still go through ingest().

import test from "node:test";
import assert from "node:assert/strict";

import { hexToBytes } from "./hex.js";
import { TargetSession, State, AbortReason } from "./state.js";

const V = {
  session_secret:  "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
  source_pubkey:   "199e64ca60662cb2d6e91d16cb065be51ad74a6ee5f8c5b0fdc53d246611ed9a",
  target_pubkey:   "89a9fa762105d0aee2b19678246fe7b823aabbc4f4bf691a1ce8a70fcd36d6e4",
  session_id:      "fb357d0f8e8d5a5ba3b2a91cb18c119e1567b07ffa38cdebb73e68df78f5a380",
  sas_input:       "e8b03a329f3a0ac37fe7fbe929171e14b72812be67e33c5d6e193543c41798d3",
  transcript_hash: "d662818ff8911fc60a2d025f8b8b4756107104e85888dd202d28db5ca2cf28d3",
  sas_code:        "863346",
};

function makeSession() {
  return new TargetSession({
    sessionSecret: hexToBytes(V.session_secret),
    sessionId: hexToBytes(V.session_id),
    sourcePubkey: hexToBytes(V.source_pubkey),
    targetPubkey: hexToBytes(V.target_pubkey),
    sasCode: V.sas_code,
    sasInput: hexToBytes(V.sas_input),
    expectedTranscriptHash: hexToBytes(V.transcript_hash),
    ecdhShared: new Uint8Array(32),
  });
}

test("state: happy path — offer → sas-confirm → payload event → user SAS ok → approve → COMPLETE", () => {
  const s = makeSession();
  const offer = s.buildOffer();
  assert.equal(offer.type, "offer");
  assert.equal(offer.session_id, V.session_id);
  assert.equal(s.state, State.OFFER_SENT);

  const r1 = s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "evt-1");
  assert.deepEqual(r1, { action: "await_payload" });
  assert.equal(s.state, State.SAS_CONFIRMED_BY_PEER);

  // Payload event arrives BEFORE user confirms SAS locally — must be buffered.
  // Only an event id enters the state machine; the ciphertext lives in session.js.
  const r2 = s.noteBufferedPayload("evt-2");
  assert.deepEqual(r2, { action: "await_user_consent" });
  assert.equal(s.state, State.PAYLOAD_BUFFERED);

  // approveImport must refuse until user confirms SAS.
  assert.equal(s.approveImport(), null);

  s.markSasConfirmedByUser();
  const complete = s.approveImport();
  assert.deepEqual(complete, { type: "complete", success: true });
  assert.equal(s.state, State.COMPLETE);
});

test("state: SAS mismatch — bad transcript_hash aborts", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.ingest({ type: "sas-confirm", transcript_hash: "00".repeat(32) }, "evt-1");
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.SAS_MISMATCH });
  assert.equal(s.state, State.ABORTED);
});

test("state: peer abort aborts session", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.ingest({ type: "abort", reason: "user_denied" }, "evt-1");
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.PEER_ABORT });
});

test("state: duplicate sas-confirm event ID is silently ignored", () => {
  const s = makeSession();
  s.buildOffer();
  s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "evt-1");
  const dup = s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "evt-1");
  assert.deepEqual(dup, { action: "ignored", reason: "duplicate" });
  assert.equal(s.state, State.SAS_CONFIRMED_BY_PEER);
});

test("state: out-of-order payload event before sas-confirm is silently ignored AND does not mutate seenEventIds (REPLAY_001/STATE_001)", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.noteBufferedPayload("evt-early");
  assert.deepEqual(r, { action: "ignored", reason: "payload_out_of_order" });
  assert.equal(s.state, State.OFFER_SENT);
  // The rejected event id must NOT be recorded.
  assert.equal(s.seenEventIds.has("evt-early"), false);
});

test("state: out-of-order control message does not mutate seenEventIds", () => {
  const s = makeSession();
  s.buildOffer();
  // Peer complete in OFFER_SENT is ignored per spec.
  const r = s.ingest({ type: "complete", success: true }, "evt-oor");
  assert.deepEqual(r, { action: "ignored", reason: "peer_complete" });
  assert.equal(s.seenEventIds.has("evt-oor"), false);
});

test("state: timeout after handshake starts aborts with TIMEOUT and wipes ctx", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.handleTimeout();
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.TIMEOUT });
  assert.equal(s.state, State.ABORTED);
  // STATE_002/SECRET_002: ctx must be released after termination.
  assert.equal(s.ctx, null);
});

test("state: user denying import aborts with USER_DENIED and clears buffer", () => {
  const s = makeSession();
  s.buildOffer();
  s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "e1");
  s.noteBufferedPayload("e2");
  const r = s.denyImport();
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.USER_DENIED });
  assert.equal(s.pendingPayloadEventId, null);
});

test("state: markSasRejectedByUser aborts with SAS_MISMATCH", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.markSasRejectedByUser();
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.SAS_MISMATCH });
});

test("state: further messages after terminal state are ignored (idempotent)", () => {
  const s = makeSession();
  s.buildOffer();
  s.markSasRejectedByUser();
  const r = s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "e1");
  assert.deepEqual(r, { action: "ignored", reason: "terminal_state" });
  // Double denial/abort is inert.
  const again = s.denyImport();
  assert.deepEqual(again, { action: "ignored", reason: "terminal_state" });
});

test("state: bogus message type after handshake aborts as PROTOCOL_ERROR", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.ingest({ type: "something-else" }, "e1");
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.PROTOCOL_ERROR });
});

test("state: payload plaintext delivered via control-ingest is ignored (never leaks payload_type)", () => {
  const s = makeSession();
  s.buildOffer();
  s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "e1");
  const r = s.ingest({ type: "payload", payload_type: "custom", payload: "{}" }, "e-payload");
  assert.deepEqual(r, { action: "ignored", reason: "payload_via_control_path" });
  assert.equal(s.state, State.SAS_CONFIRMED_BY_PEER);
  assert.equal(s.seenEventIds.has("e-payload"), false);
});

test("state: relay-exhausted signal aborts with RELAY_EXHAUSTED", () => {
  const s = makeSession();
  s.buildOffer();
  const r = s.handleRelayExhausted();
  assert.deepEqual(r, { action: "aborted", reason: AbortReason.RELAY_EXHAUSTED });
});

test("state: sasSasConfirmedByUser before payload gives consent_required as soon as payload buffers", () => {
  const s = makeSession();
  s.buildOffer();
  s.ingest({ type: "sas-confirm", transcript_hash: V.transcript_hash }, "e1");
  s.markSasConfirmedByUser();
  const r = s.noteBufferedPayload("e2");
  assert.deepEqual(r, { action: "consent_required" });
});

test("state: abort in WAITING state (before offer) is ignored", () => {
  const s = makeSession();
  const r = s.ingest({ type: "abort", reason: "premature" }, "e-early");
  assert.deepEqual(r, { action: "ignored", reason: "unexpected_abort" });
});
