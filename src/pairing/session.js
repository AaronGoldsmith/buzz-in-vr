// Target-side NIP-AB pairing session orchestrator.
//
// Owns the ephemeral keypair, derives every session value, connects to the
// pairing relay (with mid-session ordered failover), and pipes verified
// messages into the pure state machine. Payload events are held as raw
// ciphertext until BOTH consent gates (transcript match + local SAS + local
// import approval) are satisfied.
//
// Life-cycle callbacks:
//   onSasReady({ sasCode })           show 6-digit code + confirm/reject UI
//   onConsentRequired()               show consent-to-import UI (no plaintext)
//   onComplete({ payload })           pairing succeeded — validated payload
//   onAborted({ reason })             pairing ended in ABORTED
//
// Injection points (all defaulted for prod, replaced by fakes in tests):
//   openTransport(url)                WebSocket-like transport factory
//   now()                             wall-clock ms
//   setTimer/clearTimer               timer facade
//   verifyNip42(payload)              async () => boolean; NIP-42 proof of
//                                     the transferred owner nsec. Called AFTER
//                                     both consent gates, BEFORE onComplete.

import { generateSecretKey, getPublicKey } from "nostr-tools/pure";

import { hexToBytes } from "./hex.js";
import { nostrEcdh } from "./ecdh.js";
import { deriveSessionId, deriveSas, deriveTranscriptHash, formatSas } from "./derive.js";
import {
  buildPairingEvent,
  verifyEnvelopeOnly,
  decryptPairingEvent,
} from "./envelope.js";
import { openPairingRelay, browserWebSocketTransport } from "./relay.js";
import { TargetSession, State, AbortReason } from "./state.js";
import { validatePayloadOuter, validateBuzzCustomPayload } from "./payload.js";

export const PAIRING_TIMEOUT_MS = 120_000;

export async function startTargetSession({
  qr, // parsed { sourcePubkey, sessionSecretHex, relays, version }
  openTransport = browserWebSocketTransport,
  now = () => Date.now(),
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = (h) => clearTimeout(h),
  hooks = {},
  verifyNip42 = async () => true, // production wires the real relay probe
}) {
  let { onSasReady, onConsentRequired, onComplete, onAborted } = hooks;

  // Deadline starts at session creation, BEFORE derivation and relay connect
  // (TIME_001). If it fires during setup we still want to terminate cleanly.
  let terminated = false;
  let relay = null;
  let remainingRelays = null;
  let pendingPayloadEvent = null; // raw event (ciphertext) — never decrypted before dual gate
  let sessionKeys = null; // { targetPrivkey, targetPubkeyHex, sourcePubkey }
  let sessionObj = null; // TargetSession

  const timeoutHandle = setTimer(() => {
    if (sessionObj) {
      const r = sessionObj.handleTimeout();
      if (r) dispatch(r);
    } else {
      // Setup phase — nothing to state-abort. Just flip terminated and
      // release resources.
      terminate(AbortReason.TIMEOUT);
    }
  }, PAIRING_TIMEOUT_MS);

  // 1. Derive.
  const targetPrivkey = generateSecretKey(); // Uint8Array(32)
  const targetPubkeyHex = getPublicKey(targetPrivkey);
  const sourcePubkey = hexToBytes(qr.sourcePubkey);
  const sessionSecret = hexToBytes(qr.sessionSecretHex);
  const sessionId = deriveSessionId(sessionSecret);
  const targetPubkey = hexToBytes(targetPubkeyHex);
  const ecdhShared = nostrEcdh(targetPrivkey, sourcePubkey);
  const { sasCode: sasCodeBytes, sasInput } = deriveSas(ecdhShared, sessionSecret);
  const expectedTranscriptHash = deriveTranscriptHash({
    sessionId,
    sourcePubkey,
    targetPubkey,
    sasInput,
    sessionSecret,
  });
  const sasCodeStr = formatSas(sasCodeBytes);

  sessionKeys = { targetPrivkey, targetPubkeyHex, sourcePubkey };

  // 2. Wire the pure state machine.
  sessionObj = new TargetSession({
    sessionSecret,
    sessionId,
    sourcePubkey,
    targetPubkey,
    sasCode: sasCodeStr,
    sasInput,
    expectedTranscriptHash,
    ecdhShared,
  });

  // 3. Open the relay (ordered failover on initial connect AND mid-session).
  remainingRelays = [...qr.relays];
  try {
    relay = await connectNextRelay();
  } catch (err) {
    terminate(AbortReason.RELAY_EXHAUSTED);
    throw err;
  }

  // 4. Send the offer.
  const offerPlaintext = sessionObj.buildOffer();
  publish(offerPlaintext);
  onSasReady?.({ sasCode: sasCodeStr });

  async function connectNextRelay() {
    if (remainingRelays.length === 0) throw new Error("relay: exhausted");
    // openPairingRelay walks its input in order; passing the residual list
    // preserves declared ordering and lets it consume subsequent URLs on
    // reconnect. We only take the first successful connection and pop it
    // off `remainingRelays` so a later reconnect starts at the next URL.
    const attempt = [...remainingRelays];
    const opened = await openPairingRelay({
      relayUrls: attempt,
      openTransport,
      ephemeralPrivkeyBytes: targetPrivkey,
      subscription: {
        id: "pair",
        filter: { kinds: [24134], "#p": [targetPubkeyHex] },
      },
      onEvent: handleInboundEvent,
      onDisconnect: handleDisconnect,
    });
    // Remove every URL up to and including the one we opened.
    const openedIdx = remainingRelays.indexOf(opened.url);
    remainingRelays = openedIdx >= 0 ? remainingRelays.slice(openedIdx + 1) : [];
    return opened;
  }

  function handleInboundEvent(event) {
    if (terminated || !sessionObj) return;

    // Phase 1: envelope-only.
    const env = verifyEnvelopeOnly({
      event,
      ownPubkeyHex: targetPubkeyHex,
      expectedPeerPubkeyHex: qr.sourcePubkey,
    });
    if (!env.ok) return; // silently discard per spec

    // Peek at type WITHOUT storing plaintext for payload messages. To route
    // by type we still have to decrypt once, but for payload we throw the
    // decrypted result away immediately (only the id is kept — the raw event
    // is preserved for post-consent re-decryption).
    const dec = decryptPairingEvent({ event, ownPrivkeyBytes: targetPrivkey });
    if (!dec.ok) return; // silently discard

    if (dec.message.type === "payload") {
      // CONSENT_001: keep only the raw event; do not pass payload_type or
      // payload string to the state machine before both consent gates.
      const result = sessionObj.noteBufferedPayload(event.id);
      if (result.action === "ignored") return;
      // Store the raw event for post-consent re-decrypt.
      pendingPayloadEvent = event;
      dispatch(result);
      return;
    }

    // Control messages: safe to pass through decrypted.
    const result = sessionObj.ingest(dec.message, event.id);
    dispatch(result);
  }

  function handleDisconnect() {
    if (terminated || !sessionObj || sessionObj.isTerminal()) return;
    // Discard the dying relay handle; connectNextRelay opens the next one.
    relay = null;
    if (remainingRelays.length === 0) {
      const r = sessionObj.handleRelayExhausted();
      if (r) dispatch(r);
      return;
    }
    connectNextRelay()
      .then((next) => {
        if (terminated) {
          try { next.close(); } catch {}
          return;
        }
        relay = next;
        // If we were still in OFFER_SENT (peer never got our offer through
        // the failed relay), republish. Once the state has advanced past
        // OFFER_SENT the peer has demonstrably seen the offer, and any
        // subsequent message we owed them was published on the old socket;
        // the peer will retry via their own timeout/failover.
        if (sessionObj && sessionObj.state === State.OFFER_SENT) {
          publish(offerPlaintext);
        }
      })
      .catch(() => {
        if (!sessionObj || sessionObj.isTerminal()) return;
        const r = sessionObj.handleRelayExhausted();
        if (r) dispatch(r);
      });
  }

  function publish(plaintext) {
    if (!relay) return; // best-effort — used in terminal cleanup too
    try {
      const event = buildPairingEvent({
        senderPrivkeyBytes: targetPrivkey,
        recipientPubkeyBytes: sourcePubkey,
        plaintext,
        createdAt: Math.floor(now() / 1000),
      });
      relay.publish(event);
    } catch {
      // Swallow — outbound failures are not spec-fatal on their own; the
      // session either finishes another way or times out.
    }
  }

  function publishAbort(reason) {
    // Encrypted abort per SAS_001/CONSENT_002: peer must hear us end the
    // session. Best-effort; ignore transport failures.
    publish({ type: "abort", reason });
  }

  function dispatch(result) {
    if (terminated) return;
    switch (result?.action) {
      case "await_payload":
      case "await_user_consent":
        return;
      case "consent_required":
        onConsentRequired?.();
        return;
      case "aborted": {
        // If the state machine terminated due to a locally-observed failure
        // we owe the peer an encrypted abort BEFORE we tear down transport.
        // (For PEER_ABORT we don't echo — the peer initiated it.)
        if (result.reason !== AbortReason.PEER_ABORT) {
          publishAbort(mapAbortReason(result.reason));
        }
        const cb = onAborted;
        terminate(result.reason);
        cb?.({ reason: result.reason });
        return;
      }
      case "ignored":
      case undefined:
      case null:
      default:
        return;
    }
  }

  function mapAbortReason(r) {
    switch (r) {
      case AbortReason.SAS_MISMATCH: return "sas_mismatch";
      case AbortReason.USER_DENIED: return "user_denied";
      case AbortReason.TIMEOUT: return "timeout";
      case AbortReason.RELAY_EXHAUSTED: return "relay_exhausted";
      case AbortReason.NIP42_FAILED: return "nip42_failed";
      case AbortReason.PAYLOAD_INVALID: return "payload_invalid";
      default: return "protocol_error";
    }
  }

  // Idempotent cleanup: close transport, cancel timer, wipe ephemeral secrets,
  // and drop callback references.
  function terminate(_reason) {
    if (terminated) return;
    terminated = true;
    try { clearTimer(timeoutHandle); } catch {}
    try { relay?.close(); } catch {}
    relay = null;
    // Zero the ephemeral private key we hold directly (state.js zeros the
    // ctx-side copies of session_secret/sas_input/ecdh/etc).
    try { targetPrivkey.fill(0); } catch {}
    if (sessionKeys) {
      try { sessionKeys.sourcePubkey?.fill?.(0); } catch {}
      sessionKeys = null;
    }
    pendingPayloadEvent = null;
    remainingRelays = null;
    // Sever callbacks so retained closures can be collected.
    onSasReady = null;
    onConsentRequired = null;
    onComplete = null;
    onAborted = null;
  }

  return {
    get state() {
      return sessionObj ? sessionObj.state : State.ABORTED;
    },
    sasCode: sasCodeStr,
    _targetPubkeyHex: targetPubkeyHex,

    markSasConfirmedByUser() {
      if (terminated || !sessionObj) return;
      sessionObj.markSasConfirmedByUser();
      if (sessionObj.state === State.PAYLOAD_BUFFERED) {
        onConsentRequired?.();
      }
    },

    markSasRejectedByUser() {
      if (terminated || !sessionObj) return;
      const r = sessionObj.markSasRejectedByUser();
      if (r) dispatch(r);
    },

    // Both gates passed — now decrypt the buffered payload once, validate it,
    // run the injected NIP-42 proof, and only then declare success.
    async approveImport() {
      if (terminated || !sessionObj) return null;
      if (sessionObj.state !== State.PAYLOAD_BUFFERED) return null;
      if (!sessionObj.userConfirmedSas) return null;
      if (!pendingPayloadEvent) return null;

      const dec = decryptPairingEvent({
        event: pendingPayloadEvent,
        ownPrivkeyBytes: targetPrivkey,
      });
      if (!dec.ok) {
        failPayload();
        return null;
      }
      const outer = validatePayloadOuter(dec.message);
      if (!outer.ok) {
        failPayload();
        return null;
      }
      const custom = validateBuzzCustomPayload(outer.value.payloadString);
      if (!custom.ok) {
        failPayload();
        return null;
      }
      // PAYLOAD_002 / AUTH_001: prove the nsec via NIP-42 before we call it
      // a successful import. On failure send complete(success=false).
      let nip42Ok = false;
      try {
        nip42Ok = await verifyNip42({
          relayUrl: custom.value.relayUrl,
          pubkey: custom.value.pubkey,
          nsec: custom.value.nsec,
        });
      } catch {
        nip42Ok = false;
      }
      if (!nip42Ok) {
        // Best-effort informative complete + terminal abort.
        publish({ type: "complete", success: false });
        const cb = onAborted;
        const completePayload = null;
        const r = sessionObj._abort(AbortReason.NIP42_FAILED); // eslint-disable-line no-underscore-dangle
        terminate(AbortReason.NIP42_FAILED);
        cb?.({ reason: r?.reason ?? AbortReason.NIP42_FAILED });
        // Zero the derived private key we just decoded before releasing it.
        try { custom.value.privkeyBytes.fill(0); } catch {}
        return completePayload;
      }

      const completePlaintext = sessionObj.approveImport();
      if (!completePlaintext) return null;
      publish(completePlaintext);

      // Deliver a defensive shallow copy — the payload object we return
      // does NOT retain the ciphertext buffer or event reference.
      const validated = {
        relayUrl: custom.value.relayUrl,
        pubkey: custom.value.pubkey,
        nsec: custom.value.nsec,
      };
      const cb = onComplete;
      terminate("complete");
      cb?.({ payload: validated });
      return validated;

      function failPayload() {
        publish({ type: "complete", success: false });
        const cb = onAborted;
        const r = sessionObj._abort(AbortReason.PAYLOAD_INVALID); // eslint-disable-line no-underscore-dangle
        terminate(AbortReason.PAYLOAD_INVALID);
        cb?.({ reason: r?.reason ?? AbortReason.PAYLOAD_INVALID });
      }
    },

    denyImport() {
      if (terminated || !sessionObj) return;
      // Encrypted abort must precede local termination so the peer hears us.
      publishAbort("user_denied");
      const r = sessionObj.denyImport();
      // Re-route through dispatch WITHOUT re-publishing (dispatch would call
      // publishAbort again for a non-PEER_ABORT terminal). Just fire the
      // aborted callback + terminate.
      if (r?.action === "aborted") {
        const cb = onAborted;
        terminate(r.reason);
        cb?.({ reason: r.reason });
      }
    },

    cancel(reason = "user_denied") {
      if (terminated || !sessionObj || sessionObj.isTerminal()) return;
      publishAbort(reason);
      const mapped =
        reason === "sas_mismatch" ? AbortReason.SAS_MISMATCH : AbortReason.USER_DENIED;
      const r = sessionObj._abort(mapped); // eslint-disable-line no-underscore-dangle
      const cb = onAborted;
      terminate(r.reason);
      cb?.({ reason: r.reason });
    },
  };
}

export { State, AbortReason };
