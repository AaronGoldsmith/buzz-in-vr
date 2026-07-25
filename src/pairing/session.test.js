// End-to-end tests for the target session orchestrator using in-process fakes
// (fake transports, fake clock, injected NIP-42 verifier). No live relay.

import test from "node:test";
import assert from "node:assert/strict";

import { generateSecretKey, getPublicKey } from "nostr-tools/pure";
import * as nip19 from "nostr-tools/nip19";

import { startTargetSession, State, AbortReason, PAIRING_TIMEOUT_MS } from "./session.js";
import { buildPairingEvent, verifyPairingEvent } from "./envelope.js";
import { hexToBytes, bytesToHex } from "./hex.js";
import { deriveSessionId, deriveSas, deriveTranscriptHash, formatSas } from "./derive.js";
import { nostrEcdh } from "./ecdh.js";

// -------- fake transport ------------------------------------------------

function makeFakeTransport() {
  const state = {
    closed: false,
    sent: [],
    onOpen: [],
    onMessage: [],
    onClose: [],
  };
  const transport = {
    send: (s) => {
      if (state.closed) return;
      state.sent.push(s);
    },
    close: () => {
      if (state.closed) return;
      state.closed = true;
      state.onClose.forEach((h) => h());
    },
    onOpen: (h) => state.onOpen.push(h),
    onMessage: (h) => state.onMessage.push(h),
    onClose: (h) => state.onClose.push(h),
  };
  state.close = transport.close;
  return { transport, state };
}

// Fake timer facade so tests never leave a real 120-second setTimeout alive
// (which would hold the node process open until the deadline actually fires).
function fakeTimers() {
  const timers = [];
  return {
    timers,
    setTimer: (fn, ms) => {
      timers.push({ fn, ms, cancelled: false });
      return timers.length - 1;
    },
    clearTimer: (id) => {
      if (timers[id]) timers[id].cancelled = true;
    },
    fire: (id) => {
      const t = timers[id];
      if (t && !t.cancelled) t.fn();
    },
  };
}

// -------- fake peer helpers ---------------------------------------------

function makeSourcePeer() {
  const priv = generateSecretKey();
  const pub = getPublicKey(priv);
  return { priv, pub, pubBytes: hexToBytes(pub) };
}

function buildQR(sourcePub, relays, secretHex = null) {
  const secret = secretHex ?? bytesToHex(generateSecretKey());
  return { sourcePubkey: sourcePub, sessionSecretHex: secret, relays, version: 1 };
}

// Simulate the source side responding to the target's offer.
function sendFromSource({
  transportState,
  subId,
  sourcePriv,
  targetPubkeyHex,
  plaintext,
}) {
  const targetPubBytes = hexToBytes(targetPubkeyHex);
  const event = buildPairingEvent({
    senderPrivkeyBytes: sourcePriv,
    recipientPubkeyBytes: targetPubBytes,
    plaintext,
  });
  const frame = JSON.stringify(["EVENT", subId, event]);
  transportState.onMessage.forEach((h) => h(frame));
  return event;
}

// -------- ticks ---------------------------------------------------------

async function tick() {
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
}

// -----------------------------------------------------------------------

test("session: happy path with dual consent + NIP-42 pass emits onComplete with validated payload", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);

  const { transport, state: ts } = makeFakeTransport();
  const openTransport = (url) => {
    assert.equal(url, "wss://relay.a.invalid");
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };

  const events = { sasReady: [], consentRequired: 0, complete: null, aborted: null };
  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    verifyNip42: async () => true,
    hooks: {
      onSasReady: (e) => events.sasReady.push(e),
      onConsentRequired: () => (events.consentRequired += 1),
      onComplete: (e) => (events.complete = e),
      onAborted: (e) => (events.aborted = e),
    },
  });

  await tick();
  assert.equal(events.sasReady.length, 1);
  assert.equal(ts.sent.filter((s) => s.startsWith('["REQ"')).length, 1);
  assert.equal(ts.sent.filter((s) => s.startsWith('["EVENT"')).length, 1); // offer

  // Reconstruct transcript_hash so peer's sas-confirm matches.
  const sourcePubBytes = hexToBytes(qr.sourcePubkey);
  const sessionSecret = hexToBytes(qr.sessionSecretHex);
  const sessionId = deriveSessionId(sessionSecret);
  const targetPubkeyBytes = hexToBytes(s._targetPubkeyHex);
  const shared = nostrEcdh(source.priv, targetPubkeyBytes); // symmetric
  const { sasInput } = deriveSas(shared, sessionSecret);
  const transcriptHash = deriveTranscriptHash({
    sessionId,
    sourcePubkey: sourcePubBytes,
    targetPubkey: targetPubkeyBytes,
    sasInput,
    sessionSecret,
  });

  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: source.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: { type: "sas-confirm", transcript_hash: bytesToHex(transcriptHash) },
  });
  await tick();
  assert.equal(s.state, State.SAS_CONFIRMED_BY_PEER);

  // Prepare a throwaway owner keypair to embed in the payload.
  const ownerPriv = generateSecretKey();
  const ownerPub = getPublicKey(ownerPriv);
  const ownerNsec = nip19.nsecEncode(ownerPriv);

  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: source.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: {
      type: "payload",
      payload_type: "custom",
      payload: JSON.stringify({
        relayUrl: "wss://buzz.example",
        pubkey: ownerPub,
        nsec: ownerNsec,
      }),
    },
  });
  await tick();
  assert.equal(s.state, State.PAYLOAD_BUFFERED);
  // CONSENT_001: user has NOT yet confirmed SAS, so onConsentRequired must
  // NOT have fired.
  assert.equal(events.consentRequired, 0);

  s.markSasConfirmedByUser();
  assert.equal(events.consentRequired, 1);

  const importResult = await s.approveImport();
  assert.equal(importResult.pubkey, ownerPub);
  assert.equal(importResult.nsec, ownerNsec);
  assert.equal(events.complete?.payload?.pubkey, ownerPub);
  assert.equal(s.state, State.COMPLETE);
});

test("session: NIP-42 verifier failure publishes complete(success=false) and aborts (PAYLOAD_002/AUTH_001)", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  let aborted = null;
  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    verifyNip42: async () => false, // deny
    hooks: { onAborted: (e) => (aborted = e) },
  });
  await tick();

  const sourcePubBytes = hexToBytes(qr.sourcePubkey);
  const sessionSecret = hexToBytes(qr.sessionSecretHex);
  const sessionId = deriveSessionId(sessionSecret);
  const targetPubkeyBytes = hexToBytes(s._targetPubkeyHex);
  const shared = nostrEcdh(source.priv, targetPubkeyBytes);
  const { sasInput } = deriveSas(shared, sessionSecret);
  const transcriptHash = deriveTranscriptHash({
    sessionId,
    sourcePubkey: sourcePubBytes,
    targetPubkey: targetPubkeyBytes,
    sasInput,
    sessionSecret,
  });
  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: source.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: { type: "sas-confirm", transcript_hash: bytesToHex(transcriptHash) },
  });
  await tick();

  const ownerPriv = generateSecretKey();
  const ownerPub = getPublicKey(ownerPriv);
  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: source.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: {
      type: "payload",
      payload_type: "custom",
      payload: JSON.stringify({
        relayUrl: "wss://buzz.example",
        pubkey: ownerPub,
        nsec: nip19.nsecEncode(ownerPriv),
      }),
    },
  });
  await tick();

  s.markSasConfirmedByUser();
  const r = await s.approveImport();
  assert.equal(r, null);
  assert.equal(aborted?.reason, AbortReason.NIP42_FAILED);
});

test("session: transcript mismatch publishes encrypted abort to peer (SAS_001)", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  let aborted = null;
  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    hooks: { onAborted: (e) => (aborted = e) },
  });
  await tick();
  const sentBefore = ts.sent.length;

  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: source.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: { type: "sas-confirm", transcript_hash: "00".repeat(32) },
  });
  await tick();

  assert.equal(aborted?.reason, AbortReason.SAS_MISMATCH);

  // Session must have published an encrypted abort BEFORE closing.
  const outboundEvents = ts.sent
    .slice(sentBefore)
    .filter((s) => s.startsWith('["EVENT"'))
    .map((s) => JSON.parse(s)[1]);
  assert.equal(outboundEvents.length, 1);

  const decoded = verifyPairingEvent({
    event: outboundEvents[0],
    ownPrivkeyBytes: source.priv,
    ownPubkeyHex: source.pub,
    expectedPeerPubkeyHex: s._targetPubkeyHex,
  });
  assert.equal(decoded.ok, true);
  assert.equal(decoded.message.type, "abort");
  assert.equal(decoded.message.reason, "sas_mismatch");
});

test("session: mid-session disconnect fails over to next relay in order (RELAY_001)", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid", "wss://relay.b.invalid"]);

  const openedUrls = [];
  const transports = [];
  const openTransport = (url) => {
    openedUrls.push(url);
    const { transport, state } = makeFakeTransport();
    transports.push(state);
    setImmediate(() => state.onOpen.forEach((h) => h()));
    return transport;
  };

  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    hooks: {},
  });
  await tick();
  assert.deepEqual(openedUrls, ["wss://relay.a.invalid"]);

  // Kill relay A mid-session.
  transports[0].close();
  await tick();
  await tick();

  assert.deepEqual(openedUrls, ["wss://relay.a.invalid", "wss://relay.b.invalid"]);
  // Session should still be alive; offer was re-published on relay B because
  // we were in OFFER_SENT.
  assert.equal(s.state, State.OFFER_SENT);
  const eventsOnB = transports[1].sent.filter((s) => s.startsWith('["EVENT"'));
  assert.ok(eventsOnB.length >= 1, "offer re-published on failover relay");
});

test("session: relay exhaustion after mid-session disconnect aborts with RELAY_EXHAUSTED", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  let aborted = null;
  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    hooks: { onAborted: (e) => (aborted = e) },
  });
  await tick();
  ts.close();
  await tick();
  await tick();
  assert.equal(aborted?.reason, AbortReason.RELAY_EXHAUSTED);
  assert.equal(s.state, State.ABORTED);
});

test("session: deadline arms before derivation (TIME_001)", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  const timers = [];
  const setTimer = (fn, ms) => {
    timers.push({ fn, ms });
    return timers.length - 1;
  };
  const clearTimer = () => {};

  await startTargetSession({ qr, openTransport, setTimer, clearTimer, hooks: {} });
  await tick();
  // First setTimer call must be the 120-second deadline (armed at session
  // creation, BEFORE any derive/connect work).
  assert.equal(timers[0].ms, PAIRING_TIMEOUT_MS);
});

test("session: timeout in non-terminal state aborts and closes transport (TIME_001/SECRET_002)", async () => {
  const source = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  const timers = [];
  const setTimer = (fn, ms) => {
    timers.push({ fn, ms });
    return timers.length - 1;
  };
  const clearTimer = () => {};

  let aborted = null;
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer,
    clearTimer,
    hooks: { onAborted: (e) => (aborted = e) },
  });
  await tick();

  // Fire the 120s timer manually.
  timers[0].fn();
  await tick();

  assert.equal(aborted?.reason, AbortReason.TIMEOUT);
  assert.equal(ts.closed, true);
});

test("session: rejects payload from a wrong-peer signature (EVT_002 target side)", async () => {
  const source = makeSourcePeer();
  const attacker = makeSourcePeer();
  const qr = buildQR(source.pub, ["wss://relay.a.invalid"]);
  const { transport, state: ts } = makeFakeTransport();
  const openTransport = () => {
    setImmediate(() => ts.onOpen.forEach((h) => h()));
    return transport;
  };
  const timers = fakeTimers();
  const s = await startTargetSession({
    qr,
    openTransport,
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
    hooks: {},
  });
  await tick();

  // Inject an offer-response signed by an attacker key. Envelope check must
  // reject at the peer-lock stage.
  sendFromSource({
    transportState: ts,
    subId: "pair",
    sourcePriv: attacker.priv,
    targetPubkeyHex: s._targetPubkeyHex,
    plaintext: { type: "sas-confirm", transcript_hash: "00".repeat(32) },
  });
  await tick();
  // Silently discarded — still in OFFER_SENT.
  assert.equal(s.state, State.OFFER_SENT);
});
