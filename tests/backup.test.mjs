// 0.24 Quantum Backup Key: a hash-based (SLH-DSA-128s) backup key for each key card, recorded on chain in full.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9));
const rec = (payload, i) => ({ payload, block: 100 + i, time: 0, tx: '0x' + i });
// signing with SLH-DSA-128s takes about a second, so each payload is made once
const bk1 = B.backupPayload(k1, A), bk2 = B.backupPayload(k2, A), r12 = B.backupRotatePayload(k1, k2.card, A);
const en1 = B.endorsePayload(k1, A), en2 = B.endorsePayload(k2, A);

test('backup key: derived from the seed, records fit the contract and are told apart', () => {
  assert.equal(B.backupKey(k1).id, B.backupKey(C.identity(new Uint8Array(32).fill(7))).id, 'same seed, same backup key');
  assert.notEqual(B.backupKey(k1).id, B.backupKey(k2).id);
  assert.match(B.backupKey(k1).id, /^B-[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
  assert.equal(bk1.length, 7924); assert.equal(r12.length, 7924); assert.ok(bk1.length <= B.MAX_KEY);
  const x = B.readRecord(A, bk1); assert.equal(x.type, 'backup'); assert.equal(x.id, B.backupKey(k1).id);
  assert.equal(B.readRecord(R, bk1), null, 'a backup copied to another address does not check out');
  const bad = bk1.slice(); bad[500] ^= 1; assert.equal(B.readRecord(A, bad), null);
  assert.equal(B.readRecord(A, r12).type, 'rotate2'); assert.equal(en1.length, 3377); assert.equal(B.readRecord(A, en1).type, 'endorse');
  assert.throws(() => B.backupRotatePayload(k1, k1.card, A), /same/);
});

test('history: backup counts after the key, first one wins, not after revocation', () => {
  // the backup record alone does not count: the card's ML-DSA key has to vouch for it
  let h = B.buildHistory(A, [B.keyPayload(k1, A), bk1].map(rec));
  assert.equal(h.current.backup, null); assert.deepEqual(h.selfSigned, [B.backupKey(k1).id]); assert.deepEqual(h.endorsed, []);
  h = B.buildHistory(A, [B.keyPayload(k1, A), en1, bk1].map(rec));
  assert.equal(h.current.backup.id, B.backupKey(k1).id); assert.equal(h.backups, 1); assert.equal(h.backupsIgnored, 0);
  // before the key was published: ignored
  h = B.buildHistory(A, [en1, bk1, B.keyPayload(k1, A)].map(rec));
  assert.equal(h.current.backup, null); assert.equal(h.backupsIgnored, 1);
  // a backup key the card's own key did not vouch for (the wallet alone) never counts
  const fake = { ...k3, card: k1.card, _bk: undefined }, other = B.backupPayload(fake, A);
  h = B.buildHistory(A, [B.keyPayload(k1, A), other].map(rec));
  assert.equal(h.current.backup, null);
  const badEn = B.endorsePayload({ ...k3, card: k1.card, _bk: undefined }, A); // signed with k3's ML-DSA key, not k1's
  assert.equal(B.buildHistory(A, [B.keyPayload(k1, A), badEn, other].map(rec)).current.backup, null);
  // first one to complete wins
  const otherEn = B.endorsePayload({ ...k1, _bk: B.backupKey(fake) }, A);
  h = B.buildHistory(A, [B.keyPayload(k1, A), en1, bk1, otherEn, other].map(rec));
  assert.equal(h.current.backup.id, B.backupKey(k1).id); assert.equal(h.backupsIgnored, 1);
  h = B.buildHistory(A, [B.keyPayload(k1, A), otherEn, other, en1, bk1].map(rec));
  assert.equal(h.current.backup.id, B.backupKey(fake).id, 'whichever completed first counts');
  // after the key was revoked: ignored
  h = B.buildHistory(A, [B.keyPayload(k1, A), en1, B.revokePayload(k1.card, A), bk1].map(rec));
  assert.equal(h.keys[0].backup, null);
});

test('history: a rotation signed by the backup key links, and still links when checking hash signatures only', () => {
  const base = [B.keyPayload(k1, A), en1, bk1];
  // ML-DSA rotation only: linked, but not with hash signatures alone
  let recs = [...base, B.rotatePayload(k1, k2.card, A), B.keyPayload(k2, A)].map(rec);
  let h = B.buildHistory(A, recs);
  assert.equal(h.keys[1].linked, 'linked'); assert.deepEqual(h.keys[1].links, { dsa: true, slh: false });
  assert.equal(B.buildHistory(A, recs, { hashOnly: true }).keys[1].linked, 'wallet');
  // both: linked either way
  recs = [...base, B.rotatePayload(k1, k2.card, A), r12, B.keyPayload(k2, A), en2, bk2].map(rec);
  h = B.buildHistory(A, recs);
  assert.deepEqual(h.keys[1].links, { dsa: true, slh: true }); assert.equal(h.hashRotations, 1);
  assert.equal(B.buildHistory(A, recs, { hashOnly: true }).keys[1].linked, 'linked');
  assert.equal(h.current.backup.id, B.backupKey(k2).id);
  // backup rotation alone links too
  assert.equal(B.buildHistory(A, [...base, r12, B.keyPayload(k2, A)].map(rec)).keys[1].linked, 'linked');
  // without the old key's backup on chain first, a backup rotation does not link
  assert.equal(B.buildHistory(A, [B.keyPayload(k1, A), en1, r12, bk1, B.keyPayload(k2, A)].map(rec)).keys[1].linked, 'wallet');
  // nor after the old key was revoked
  assert.equal(B.buildHistory(A, [...base, B.revokePayload(k1.card, A), r12, B.keyPayload(k2, A)].map(rec)).keys[1].linked, 'wallet');
  // nor one signed by another backup key
  const forged = B.backupRotatePayload(k3, k2.card, A); forged.set(B.cardHash(k1.card), 4);
  assert.equal(B.buildHistory(A, [...base, forged, B.keyPayload(k2, A)].map(rec)).keys[1].linked, 'wallet');
});

test('prepare: backup and backup rotation go through the wallet, with checks first', async () => {
  const net = chain();
  await assert.rejects(MS.prepareBackup(k1, o(net, A)), /no key published/);
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await assert.rejects(MS.prepareBackupRotation(k1, k2, o(net, A)), /no backup key/);
  const p = await MS.prepareBackup(k1, o(net, A)); assert.equal(p.backupId, B.backupKey(k1).id);
  assert.deepEqual(p.steps.map((x) => x.step), ['endorse', 'backup']);
  await B.send(p.steps[0]);
  const q = await MS.prepareBackup(k1, o(net, A)); assert.deepEqual(q.steps.map((x) => x.step), ['backup'], 'a half-done backup only needs the missing step');
  await B.send(q.steps[0]);
  await assert.rejects(MS.prepareBackup(k1, o(net, A)), /already has a backup/);
  await assert.rejects(MS.prepareBackup(k2, o(net, A)), /different key/);
  await B.send(await MS.prepareRotation(k1, k2, o(net, A)));
  await B.send(await MS.prepareBackupRotation(k1, k2, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, A)));
  const h = await B.historyOf(A, net.f, { hashOnly: true });
  assert.equal(h.keys[1].linked, 'linked'); assert.equal(h.keys[0].backup.id, B.backupKey(k1).id); assert.equal(h.current.backup, null);
});
