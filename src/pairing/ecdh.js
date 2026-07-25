// Nostr-style ECDH: the shared secret is the 32-byte x-coordinate of
// point(own_private) * point(peer_pubkey_xonly). Matches
// nostr::util::generate_shared_key used by block-buzz.

import { getSharedSecret } from "@noble/secp256k1";

// Peer pubkeys in Nostr are x-only (32 bytes). secp256k1 needs a parity byte;
// nostr uses even-y by convention, so we prepend 0x02.
export function nostrEcdh(ownPrivkey, peerXonlyPubkey) {
  if (ownPrivkey.length !== 32) throw new Error("ecdh: own privkey must be 32 bytes");
  if (peerXonlyPubkey.length !== 32) throw new Error("ecdh: peer pubkey must be 32 bytes x-only");
  const compressed = new Uint8Array(33);
  compressed[0] = 0x02;
  compressed.set(peerXonlyPubkey, 1);
  // getSharedSecret returns 33-byte compressed point (0x02/0x03 || x). Drop the parity byte.
  const shared = getSharedSecret(ownPrivkey, compressed, true);
  return shared.slice(1);
}
