import test from "node:test";
import assert from "node:assert/strict";

import { SourcePeerLock } from "./peerLock.js";

const A = "a".repeat(64);
const B = "b".repeat(64);

test("peerLock: first valid acquire locks", () => {
  const l = new SourcePeerLock();
  assert.deepEqual(l.acquire(A), { locked: true });
  assert.equal(l.peer, A);
});

test("peerLock: same-peer re-acquire is idempotent", () => {
  const l = new SourcePeerLock();
  l.acquire(A);
  assert.deepEqual(l.acquire(A), { locked: true, alreadyLocked: true });
  assert.equal(l.peer, A);
});

test("peerLock: different peer after lock is rejected without state change", () => {
  const l = new SourcePeerLock();
  l.acquire(A);
  const result = l.acquire(B);
  assert.deepEqual(result, { locked: false, reason: "peer_lock_violated" });
  assert.equal(l.peer, A);
});

test("peerLock: rejects malformed pubkey without locking", () => {
  const l = new SourcePeerLock();
  assert.deepEqual(l.acquire("nothex"), { locked: false, reason: "bad_pubkey" });
  assert.equal(l.peer, null);
  assert.deepEqual(l.acquire(""), { locked: false, reason: "bad_pubkey" });
  assert.deepEqual(l.acquire("AA".repeat(32)), { locked: false, reason: "bad_pubkey" });
});
