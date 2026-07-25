// nostrpair:// v1 QR parser.
// Format (from block-buzz NIP-AB.md and pairing/qr.rs):
//   nostrpair://<source_ephemeral_pubkey_hex>?secret=<hex>&relay=<encoded-ws-url>[&relay=...]&v=1
// Hard limits:
//   - source_pubkey and secret are exactly 64 lowercase hex chars.
//   - relay must be ws:// or wss://.
//   - v must be 1 (absent tolerated as legacy v1 per the spec note).
//   - URI length ≤ 2048.

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_URI = 2048;

export function parseNostrpairUri(uri) {
  if (typeof uri !== "string") throw new Error("qr: uri must be a string");
  if (uri.length > MAX_URI) throw new Error("qr: uri exceeds 2048 chars");
  if (!uri.startsWith("nostrpair://")) throw new Error("qr: wrong scheme");

  // URL doesn't grok custom schemes reliably in every runtime, so we split by hand.
  const afterScheme = uri.slice("nostrpair://".length);
  const qIndex = afterScheme.indexOf("?");
  if (qIndex < 0) throw new Error("qr: missing query string");

  const sourcePubkey = afterScheme.slice(0, qIndex);
  if (!HEX64.test(sourcePubkey)) throw new Error("qr: bad source pubkey");

  const query = new URLSearchParams(afterScheme.slice(qIndex + 1));

  const secret = query.get("secret");
  if (!secret || !HEX64.test(secret)) throw new Error("qr: bad session secret");
  // QR_002: an all-zero 32-byte session secret is structurally valid hex but
  // trivially degenerate — deriving from it produces a fixed session_id/SAS/
  // transcript_hash across every session and defeats the whole handshake.
  // Reject before any key derivation or network work.
  if (/^0{64}$/.test(secret)) throw new Error("qr: zero session secret");

  const relays = query.getAll("relay");
  if (relays.length === 0) throw new Error("qr: missing relay");
  for (const r of relays) {
    if (!/^wss?:\/\//i.test(r)) throw new Error(`qr: relay must be ws(s)://: ${r}`);
  }

  const rawVersion = query.get("v");
  if (rawVersion !== null && rawVersion !== "1") {
    throw new Error(`qr: unsupported version ${rawVersion}`);
  }

  return { sourcePubkey, sessionSecretHex: secret, relays, version: 1 };
}
