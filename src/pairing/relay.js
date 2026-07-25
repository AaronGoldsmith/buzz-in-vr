// Minimal Nostr relay client for NIP-AB pairing.
//
// Handles just the frames pairing needs:
//   →  ["REQ", subId, filter]
//   →  ["EVENT", event]
//   →  ["AUTH", authEvent]                       (in reply to challenge)
//   ←  ["EVENT", subId, event]
//   ←  ["AUTH", challenge]                       (NIP-42)
//   ←  ["OK", eventId, accepted, message]
//   ←  ["CLOSED", subId, reason]
//   ←  ["NOTICE", message]
//
// It does NOT implement general Nostr semantics — this client exists solely
// to move kind:24134 events over the pairing relay. AUTH is answered with an
// ephemeral-key-signed kind:22242 event when the source relay demands it
// (this is optional per NIP-AB but supported).
//
// Transport is injectable: pass a `openTransport(url)` factory that returns
// a { send(str), close(), onMessage(cb), onClose(cb), onOpen(cb) } object.
// The default browser transport wraps a real WebSocket; tests inject a fake.

import { finalizeEvent } from "nostr-tools/pure";

const NIP42_KIND = 22242;

// Default browser transport factory — a thin WebSocket wrapper. In Node tests
// we never call this; the test injects a fake transport factory instead.
export function browserWebSocketTransport(url) {
  // eslint-disable-next-line no-undef
  const ws = new WebSocket(url);
  const handlers = { open: [], message: [], close: [] };
  ws.addEventListener("open", () => handlers.open.forEach((h) => h()));
  ws.addEventListener("message", (e) => handlers.message.forEach((h) => h(String(e.data))));
  ws.addEventListener("close", () => handlers.close.forEach((h) => h()));
  return {
    send: (s) => ws.send(s),
    close: () => ws.close(),
    onOpen: (h) => handlers.open.push(h),
    onMessage: (h) => handlers.message.push(h),
    onClose: (h) => handlers.close.push(h),
  };
}

// Open the first relay in `relayUrls` that connects successfully. If it
// disconnects mid-session, the caller learns via `onDisconnect` and can
// decide whether to fail the session or attempt failover.
//
// NIP-AB is short-lived (120s), so we do NOT auto-reconnect the same URL —
// once a session's active transport dies we advance to the next URL, and if
// none remain we surface the disconnect to the session.
export async function openPairingRelay({
  relayUrls,
  openTransport,
  ephemeralPrivkeyBytes,
  onEvent, // (event) => void
  onDisconnect, // (reason) => void
  subscription, // { id, filter }
  connectTimeoutMs = 5000,
}) {
  if (!Array.isArray(relayUrls) || relayUrls.length === 0) {
    throw new Error("relay: at least one relay URL required");
  }

  let lastError = null;
  const remaining = [...relayUrls];
  while (remaining.length > 0) {
    const url = remaining.shift();
    try {
      const client = await tryOpen(url, {
        openTransport,
        ephemeralPrivkeyBytes,
        onEvent,
        subscription,
        connectTimeoutMs,
      });
      // Wire disconnect handler now that we're the live connection.
      client._transport.onClose(() => onDisconnect({ url, reason: "closed" }));
      return client;
    } catch (err) {
      lastError = err;
      // Try next URL.
    }
  }
  throw lastError ?? new Error("relay: no URL succeeded");
}

async function tryOpen(url, opts) {
  const { openTransport, ephemeralPrivkeyBytes, onEvent, subscription, connectTimeoutMs } = opts;
  const transport = openTransport(url);

  // Wait for open (or fail-fast on close/timeout).
  await new Promise((resolve, reject) => {
    let done = false;
    const finish = (fn) => {
      if (done) return;
      done = true;
      fn();
    };
    const t = setTimeout(() => finish(() => reject(new Error(`relay: connect timeout ${url}`))), connectTimeoutMs);
    transport.onOpen(() => finish(() => (clearTimeout(t), resolve())));
    transport.onClose(() => finish(() => (clearTimeout(t), reject(new Error(`relay: closed during connect ${url}`)))));
  });

  // Dispatch inbound frames.
  transport.onMessage((raw) => {
    let frame;
    try {
      frame = JSON.parse(raw);
    } catch {
      return; // silently discard malformed
    }
    if (!Array.isArray(frame) || frame.length < 1) return;
    switch (frame[0]) {
      case "EVENT": {
        const sub = frame[1];
        const event = frame[2];
        if (sub === subscription.id && event && typeof event === "object") onEvent(event);
        return;
      }
      case "AUTH": {
        const challenge = frame[1];
        if (typeof challenge !== "string" || challenge.length === 0) return;
        try {
          const authEvent = finalizeEvent(
            {
              kind: NIP42_KIND,
              created_at: Math.floor(Date.now() / 1000),
              tags: [
                ["relay", url],
                ["challenge", challenge],
              ],
              content: "",
            },
            ephemeralPrivkeyBytes
          );
          transport.send(JSON.stringify(["AUTH", authEvent]));
        } catch {
          // If we can't sign the challenge we just don't reply — pairing
          // events may still flow on open relays that treat AUTH as optional.
        }
        return;
      }
      case "OK":
      case "CLOSED":
      case "NOTICE":
      case "EOSE":
      default:
        return;
    }
  });

  // Send our REQ.
  transport.send(JSON.stringify(["REQ", subscription.id, subscription.filter]));

  return {
    url,
    publish(event) {
      transport.send(JSON.stringify(["EVENT", event]));
    },
    close() {
      try {
        transport.close();
      } catch {}
    },
    _transport: transport,
  };
}
