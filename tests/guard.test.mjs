// 0.25 Quantum Guard: key changes wait 3 days, need proof of possession, can be cancelled; old keys can't come back.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as C from '../src/crypto.js';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9));
const D = 24 * 3600 * 1000;
// [payload, day]: records at increasing block times
const recs = (list) => list.map(([payload, day], i) => ({ payload, block: 100 + i, time: day * D + i, tx: '0x' + i }));
const H = (list, now = 99 * D) => B.buildHistory(A, recs(list), { now });
const key = (k) => B.keyPayload(k, A), g1 = B.guardPayload(k1, A);

test('guard records: sizes fit, read back, told apart from other records', () => {
  assert.equal(g1.length, 3345); assert.equal(B.readRecord(A, g1).type, 'guard');
  const ac = B.acceptPayload(k2, k1.card, A); assert.equal(ac.length, 3377); assert.equal(B.readRecord(A, ac).type, 'accept');
  const c1 = B.cancelPayload(k1, k2.card, A); assert.equal(c1.length, 3346); assert.equal(B.readRecord(A, c1).type, 'cancel');
  assert.throws(() => B.acceptPayload(k1, k1.card, A), /same/);
  assert.equal(B.readRecord(A, B.rotatePayload(k1, k2.card, A)).type, 'rotate', 'a rotation of the same length is still a rotation');
});

test('without Guard nothing changes: a wallet-only key is in force at once', () => {
  const h = H([[key(k1), 0], [key(k3), 1]]);
  assert.equal(h.guard.on, false); assert.equal(h.current.id, k3.id); assert.equal(h.current.linked, 'wallet');
});

test('Guard only counts when the key in force signs it', () => {
  assert.equal(H([[key(k1), 0], [g1, 0]]).guard.on, true);
  assert.equal(H([[key(k1), 0], [B.guardPayload(k2, A), 0]]).guard.on, false, 'another key cannot turn it on');
  assert.equal(B.buildHistory(R, recs([[B.keyPayload(k1, R), 0], [g1, 0]])).guard.on, false, 'a guard copied from another address does not count');
  assert.equal(H([[g1, 0], [key(k1), 0]]).guard.on, false, 'before the key was published: ignored');
});

test('a proper rotation waits 3 days, then is in force and linked', () => {
  const list = [[key(k1), 0], [g1, 0], [B.rotatePayload(k1, k2.card, A), 1], [key(k2), 1], [B.acceptPayload(k2, k1.card, A), 1]];
  let h = H(list, 2 * D);
  assert.equal(h.current.id, k1.id, 'still the old key while it waits');
  assert.equal(h.guard.pending.kind, 'key'); assert.equal(h.guard.pending.id, k2.id); assert.ok(h.guard.pending.accepted);
  assert.equal(h.guard.pending.due, 1 * D + 3 + B.GUARD_DELAY);
  h = H(list, 5 * D);
  assert.equal(h.current.id, k2.id); assert.equal(h.current.linked, 'linked'); assert.equal(h.guard.pending, null); assert.ok(h.current.accepted);
  assert.equal(B.signerStatus(H(list, 2 * D), k2.sigPk), null, 'a waiting key does not sign for the address yet');
});

test('a new key without proof of possession never counts', () => {
  const h = H([[key(k1), 0], [g1, 0], [key(k3), 1]]);
  assert.equal(h.current.id, k1.id); assert.equal(h.guard.blocked[0].why, 'unproven');
  // proof sent after the 3 days is too late
  const late = H([[key(k1), 0], [g1, 0], [key(k3), 1], [B.acceptPayload(k3, k1.card, A), 5]]);
  assert.equal(late.current.id, k1.id); assert.equal(late.guard.blocked[0].why, 'unproven');
  // proof for a different change does not count
  const wrong = H([[key(k1), 0], [g1, 0], [key(k3), 1], [B.acceptPayload(k3, k2.card, A), 1]]);
  assert.equal(wrong.current.id, k1.id);
});

test('a wallet-only change can be cancelled by the key in force within 3 days', () => {
  const steal = [[key(k1), 0], [g1, 0], [key(k3), 1], [B.acceptPayload(k3, k1.card, A), 1]];
  assert.equal(H(steal).current.id, k3.id, 'not cancelled: it is in force after 3 days, shown as a wallet-only change');
  assert.equal(H(steal).current.linked, 'wallet');
  let h = H([...steal, [B.cancelPayload(k1, k3.card, A), 2]]);
  assert.equal(h.current.id, k1.id); assert.equal(h.guard.blocked[0].why, 'cancelled'); assert.ok(h.guard.blocked[0].by);
  h = H([...steal, [B.cancelPayload(k1, k3.card, A), 6]]);
  assert.equal(h.current.id, k3.id, 'a cancel after the 3 days is too late');
  h = H([...steal, [B.cancelPayload(k2, k3.card, A), 2]]);
  assert.equal(h.current.id, k3.id, 'only the key in force can cancel');
  // while it waits, the cancel shows
  h = H([...steal, [B.cancelPayload(k1, k3.card, A), 2]], 3 * D);
  assert.ok(h.guard.pending.cancelled); assert.equal(h.current.id, k1.id);
});

test('an old key can never come back, and one change waits at a time', () => {
  const rot = [[key(k1), 0], [g1, 0], [B.rotatePayload(k1, k2.card, A), 1], [key(k2), 1], [B.acceptPayload(k2, k1.card, A), 1]];
  let h = H([...rot, [key(k1), 6], [B.acceptPayload(k1, k2.card, A), 6]]);
  assert.equal(h.current.id, k2.id); assert.equal(h.guard.blocked[0].why, 'reused');
  h = H([[key(k1), 0], [g1, 0], [key(k2), 1], [key(k3), 2]], 2.5 * D);
  assert.equal(h.guard.pending.id, k2.id); assert.equal(h.guard.blocked[0].why, 'busy');
  // without Guard a key can be published again, as before
  assert.equal(H([[key(k1), 0], [key(k2), 1], [key(k1), 2]]).current.id, k1.id);
});

test('a wallet-only revocation waits and can be cancelled; a signed one is at once', () => {
  const rv = [[key(k1), 0], [g1, 0], [B.revokePayload(k1.card, A), 1]];
  assert.equal(H(rv, 2 * D).current.revoked, null); assert.equal(H(rv, 2 * D).guard.pending.kind, 'revoke');
  assert.ok(H(rv, 5 * D).current.revoked);
  assert.equal(H([...rv, [B.cancelPayload(k1, k1.card, A), 2]]).current.revoked, null);
  assert.ok(H([[key(k1), 0], [g1, 0], [B.revokePayload(k1.card, A, k1), 1]], 1.5 * D).current.revoked);
});

test('the backup key can cancel too, once it counts', () => {
  const steal = [[key(k1), 0], [g1, 0], [key(k3), 1], [B.acceptPayload(k3, k1.card, A), 1]];
  const cb = B.cancelPayload(k1, k3.card, A, { backup: true });
  assert.equal(cb.length, 7893);
  assert.equal(H([...steal, [cb, 2]]).current.id, k3.id, 'no backup key on chain: does not count');
  const withBk = [[key(k1), 0], [B.endorsePayload(k1, A), 0], [B.backupPayload(k1, A), 0], ...steal.slice(1)];
  assert.equal(H([...withBk, [cb, 2]]).current.id, k1.id);
});

// the app's steps on a fake chain whose blocks are a few minutes old, so the 3 days are still running
import * as MS from '../src/messages.js';
import { chain, o } from './chain.mjs';
test('guard: prepareGuard, rotation + accept, cancel through messages.js', async () => {
  const net = chain({ t0: Math.floor(Date.now() / 1000) - B.START - 600 }), A = '0x2222222222222222222222222222222222222222';
  const k1 = C.identity(new Uint8Array(32).fill(21)), k2 = C.identity(new Uint8Array(32).fill(22)), k3 = C.identity(new Uint8Array(32).fill(23));
  await assert.rejects(MS.prepareGuard(k1, o(net, A)), /no key published/);
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await assert.rejects(MS.prepareGuard(k2, o(net, A)), /different key in force/);
  await B.send(await MS.prepareGuard(k1, o(net, A)));
  await assert.rejects(MS.prepareGuard(k1, o(net, A)), /already on/);
  await assert.rejects(MS.prepareCancel(k1, o(net, A)), /Nothing is waiting/);
  // rotate: the old key signs over, the new key is published, then it proves itself
  await B.send(await MS.prepareRotation(k1, k2, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, A)));
  let cur = await B.keyOf(A, net.f);
  assert.equal(cur.id, k1.id); assert.equal(cur.history.guard.pending.id, k2.id); assert.equal(cur.history.guard.pending.accepted, null);
  await assert.rejects(MS.prepareBackup(k2, o(net, A)), /waiting for Guard/);
  await assert.rejects(MS.prepareAccept(k3, o(net, A)), /not waiting/);
  await B.send(await MS.prepareAccept(k2, o(net, A)));
  cur = await B.keyOf(A, net.f);
  assert.ok(cur.history.guard.pending.accepted); assert.equal(cur.id, k1.id);
  await assert.rejects(MS.prepareAccept(k2, o(net, A)), /already proved/);
  // only the key in force cancels
  await assert.rejects(MS.prepareCancel(k2, o(net, A)), /Only the key in force/);
  await B.send(await MS.prepareCancel(k1, o(net, A)));
  cur = await B.keyOf(A, net.f);
  assert.ok(cur.history.guard.pending.cancelled);
  await assert.rejects(MS.prepareCancel(k1, o(net, A)), /already cancelled/);
  // once its time is up it is dropped; k1 stays
  const h = await B.historyOf(A, net.f, { now: Date.now() + B.GUARD_DELAY + 1000 });
  assert.equal(h.current.id, k1.id); assert.equal(h.guard.blocked[0].why, 'cancelled'); assert.equal(h.guard.pending, null);
});
