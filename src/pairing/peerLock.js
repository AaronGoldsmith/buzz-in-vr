// Source-side peer lock (NIP-AB §"Peer lock").
//
// buzz-in-vr's runtime role is TARGET (Quest scans a desktop QR), so a full
// source-side state machine is out of scope. What we DO need — and what task_11
// EVT_002 verifies — is a small pure helper that any source-side implementer
// can drop in to enforce the contract:
//
//   "Source locks to the first valid offer key and silently ignores every
//    later offer/peer."
//
// The lock is per-session, one-way, and does not mutate on rejected input.

export class SourcePeerLock {
  constructor() {
    this._locked = null; // lowercase-hex x-only pubkey of first accepted peer
  }

  // Attempt to lock to `peerPubkeyHex`. Returns { locked: true } on the first
  // valid call, { locked: true, alreadyLocked: true } on repeat calls with the
  // same peer, and { locked: false, reason } for every other case. State is
  // NEVER mutated on a rejection.
  acquire(peerPubkeyHex) {
    if (typeof peerPubkeyHex !== "string" || !/^[0-9a-f]{64}$/.test(peerPubkeyHex)) {
      return { locked: false, reason: "bad_pubkey" };
    }
    if (this._locked === null) {
      this._locked = peerPubkeyHex;
      return { locked: true };
    }
    if (this._locked === peerPubkeyHex) {
      return { locked: true, alreadyLocked: true };
    }
    return { locked: false, reason: "peer_lock_violated" };
  }

  get peer() {
    return this._locked;
  }
}
