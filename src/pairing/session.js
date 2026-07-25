// Target-side NIP-AB pairing session orchestrator.
//
// Owns the ephemeral keypair, derives every session value (session_id, ECDH,
// SAS, transcript_hash), opens the pairing relay, subscribes to kind:24134
// events addressed to our ephemeral pubkey, sends the initial offer, and
// pipes decrypted messages into the pure state machine (state.js).
//
// Emits life-cycle callbacks:
//   onSasReady({ sasCode })                     — show 6-digit code + confirm/reject UI
//   onConsentRequired({ payload })              — show consent-to-import UI
//   onComplete({ payload })                     — pairing succeeded, payload safe to import
//   onAborted({ reason })                       — pairing ended in ABORTED for `reason`
//
// The session never persists secrets. It hands `payload` (the decrypted
// application-specific string) to onComplete exactly once, then the caller
// is responsible for validating + storing it (with explicit user consent
// already collected via approveImport()/denyImport()).

import { generateSecretKey, getPublicKey } from "nostr-tools/pure";

import { hexToBytes, bytesToHex } from "./hex.js";
import { nostrEcdh } from "./ecdh.js";
import { deriveSessionId, deriveSas, deriveTranscriptHash, formatSas } from "./derive.js";
import { buildPairingEvent, verifyPairingEvent } from "./envelope.js";
import { openPairingRelay, browserWebSocketTransport } from "./relay.js";
import { TargetSession, State, AbortReason } from "./state.js";

export const PAIRING_TIMEOUT_MS = 120_000;

export async function startTargetSession({
  qr, // parsed { sourcePubkey, sessionSecretHex, relays, version }
  openTransport = browserWebSocketTransport,
  now = () => Date.now(),
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = (h) => clearTimeout(h),
  hooks = {}, // { onSasReady, onConsentRequired, onComplete, onAborted }
}) {
  const { onSasReady, onConsentRequired, onComplete, onAborted } = hooks;

  // 1. Derive everything from the QR + a fresh ephemeral keypair.
  const targetPrivkey = generateSecretKey(); // Uint8Array(32)
  const targetPubkeyHex = getPublicKey(targetPrivkey); // 64 hex
  const targetPubkey = hexToBytes(targetPubkeyHex);

  const sourcePubkey = hexToBytes(qr.sourcePubkey);
  const sessionSecret = hexToBytes(qr.sessionSecretHex);
  const sessionId = deriveSessionId(sessionSecret);

  const ecdhShared = nostrEcdh(targetPrivkey, sourcePubkey);
  const { sasCode, sasInput } = deriveSas(ecdhShared, sessionSecret);
  const expectedTranscriptHash = deriveTranscriptHash({
    sessionId,
    sourcePubkey,
    targetPubkey,
    sasInput,
    sessionSecret,
  });
  // ecdhShared: intentionally not zeroed — noble returns fresh arrays we
  // control and let GC collect. When we port to a stricter storage story we
  // can add explicit .fill(0) on GC-hostile paths; for pairing scope the
  // process ends this session before secrets outlive the tab.

  // 2. Wire the pure state machine.
  const session = new TargetSession({
    sessionSecret,
    sessionId,
    sourcePubkey,
    targetPubkey,
    sasCode: formatSas(sasCode),
    sasInput,
    expectedTranscriptHash,
    ecdhShared,
  });

  // 3. Open the relay.
  let relay;
  const handleInboundEvent = (event) => {
    const verdict = verifyPairingEvent({
      event,
      ownPrivkeyBytes: targetPrivkey,
      ownPubkeyHex: targetPubkeyHex,
      expectedPeerPubkeyHex: qr.sourcePubkey,
    });
    if (!verdict.ok) return; // silently discard invalid frames per spec

    const result = session.ingest(verdict.message, event.id);
    dispatch(result);
  };

  relay = await openPairingRelay({
    relayUrls: qr.relays,
    openTransport,
    ephemeralPrivkeyBytes: targetPrivkey,
    subscription: {
      id: "pair",
      filter: { kinds: [24134], "#p": [targetPubkeyHex] },
    },
    onEvent: handleInboundEvent,
    onDisconnect: () => {
      if (!session.isTerminal()) {
        dispatch(session._abort(AbortReason.PROTOCOL_ERROR)); // eslint-disable-line no-underscore-dangle
      }
    },
  });

  // 4. Send the offer.
  const offer = session.buildOffer();
  publish(offer);
  onSasReady?.({ sasCode: formatSas(sasCode) });

  // 5. Arm the 120-second protocol timeout.
  const timeoutHandle = setTimer(() => {
    const result = session.handleTimeout();
    if (result) dispatch(result);
  }, PAIRING_TIMEOUT_MS);

  function publish(plaintext) {
    const event = buildPairingEvent({
      senderPrivkeyBytes: targetPrivkey,
      recipientPubkeyBytes: sourcePubkey,
      plaintext,
      createdAt: Math.floor(now() / 1000),
    });
    relay.publish(event);
  }

  function dispatch(result) {
    switch (result?.action) {
      case "await_payload":
        // Nothing to do; wait for the payload event.
        return;
      case "await_user_consent":
        // User hasn't yet compared SAS locally; consent flow will be triggered
        // when they do via markSasConfirmedByUser() below.
        return;
      case "consent_required":
        onConsentRequired?.({ payload: result.payload });
        return;
      case "aborted":
        finish();
        onAborted?.({ reason: result.reason });
        return;
      case "ignored":
      case undefined:
      case null:
        return;
      default:
        return;
    }
  }

  function finish() {
    clearTimer(timeoutHandle);
    try {
      relay?.close();
    } catch {}
  }

  return {
    get state() {
      return session.state;
    },
    sasCode: formatSas(sasCode),
    // Test-only: peer needs to know target pubkey to address kind:24134 events.
    // Safe to expose because pubkeys are, by definition, public.
    _targetPubkeyHex: targetPubkeyHex,
    // Called after user visually compared the SAS on both devices.
    markSasConfirmedByUser() {
      session.markSasConfirmedByUser();
      // If payload already buffered and user just now confirmed SAS, we owe
      // the consent prompt.
      if (session.state === State.PAYLOAD_BUFFERED) {
        onConsentRequired?.({ payload: session.pendingPayload });
      }
    },
    markSasRejectedByUser() {
      const r = session.markSasRejectedByUser();
      if (r) dispatch(r);
    },
    // Called after user consented to import the (already-decrypted) payload.
    approveImport() {
      const complete = session.approveImport();
      if (!complete) return null;
      publish(complete);
      finish();
      onComplete?.({ payload: session.pendingPayload });
      return session.pendingPayload;
    },
    // Called after user declined to import the payload.
    denyImport() {
      // Best-effort abort message to peer.
      try {
        publish({ type: "abort", reason: "user_denied" });
      } catch {}
      const r = session.denyImport();
      dispatch(r);
    },
    // Escape hatch for tests / UI unmount.
    cancel(reason = "user_denied") {
      if (session.isTerminal()) return;
      try {
        publish({ type: "abort", reason });
      } catch {}
      const r = session._abort(reason === "sas_mismatch" ? AbortReason.SAS_MISMATCH : AbortReason.USER_DENIED); // eslint-disable-line no-underscore-dangle
      dispatch(r);
    },
  };
}

// Re-export for convenience.
export { State, AbortReason };

// Internal helper used only by tests to lift target pubkey out of a session
// context after start. Not exported.
function _unused() {
  return bytesToHex(new Uint8Array(0));
}
