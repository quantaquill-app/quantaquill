// 0.20 Quantum Witness: a photo signed with ML-DSA-65 and SLH-DSA at once, recorded on chain, checked against key history.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as CS from '../src/cosign.js';
import * as W from '../src/witness.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9));
const photo = new Uint8Array(5000).map((_, i) => (i * 31 + 7) & 255);
const T = 1765000123456;

test('witness: signed twice on the device, checked offline', () => {
  const w = W.witness(k1, photo, { name: 'IMG_0001.jpg', t: T });
  assert.equal(w.hash, W.fileHash(photo)); assert.equal(w.t, T); assert.equal(w.id, k1.id);
  const c = W.checkProof(w.proof, photo);
  assert.equal(c.ok, true); assert.equal(c.dsaOk, true); assert.equal(c.slhOk, true); assert.equal(c.fileOk, true);
  assert.equal(c.name, 'IMG_0001.jpg'); assert.equal(c.t, T); assert.equal(c.id, k1.id); assert.equal(c.hashId, C.hashId(k1.hashPk));
  // one changed byte in the photo
  const p2 = photo.slice(); p2[100] ^= 1;
  assert.equal(W.checkProof(w.proof, p2).fileOk, false); assert.equal(W.checkProof(w.proof, p2).ok, false);
  // a changed time breaks both signatures
  const bad = w.proof.slice(), s = new TextDecoder().decode(bad.subarray(8, 8 + new DataView(bad.buffer).getUint32(4)));
  const fake = new TextEncoder().encode(s.replace(String(T), String(T - 1)));
  const forged = new Uint8Array([...bad.subarray(0, 4), 0, 0, 0, 0, ...fake, ...bad.subarray(8 + s.length)]); new DataView(forged.buffer).setUint32(4, fake.length);
  const cf = W.checkProof(forged, photo); assert.equal(cf.dsaOk, false); assert.equal(cf.slhOk, false);
  // a damaged SLH-DSA signature fails both: ML-DSA-65 covers its hash
  const d2 = w.proof.slice(); d2[d2.length - 5] ^= 1;
  const c2 = W.checkProof(d2, photo); assert.equal(c2.slhOk, false); assert.equal(c2.dsaOk, false);
  assert.throws(() => W.checkProof(w.proof.slice(0, -1)), /damaged or cut short/);
  assert.throws(() => W.checkProof(new Uint8Array(40)), /not a Quantaquill witness/);
  assert.throws(() => W.witness(k1, new Uint8Array(0)), /empty/);
});

test('witness: record on chain, found by the file, kept out of the inbox, SLH-DSA checked from the .qqw', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  const w = W.witness(k1, photo, { name: 'a.jpg', t: T });
  const p = await W.prepareWitness(k1, w.proof, o(net, A));
  assert.equal(p.address, CS.fileAddress(w.hash));
  await B.send(p);
  const box = B.logBytes(net.logs[1].data);
  assert.equal(box.length, W.LEN); assert.equal(box.length, 3385); assert.equal(B.boxKind(box), 'witness');
  assert.deepEqual(W.readWitness(box).hash, w.hash); assert.equal(W.readWitness(box).t, T);
  const s = await W.witnesses(w.hash, net.f);
  assert.equal(s.valid, 1); assert.equal(s.rows[0].by, A); assert.equal(s.rows[0].status, 'current'); assert.equal(s.rows[0].keyId, k1.id);
  assert.equal(s.rows[0].t, T); assert.equal(s.rows[0].slhOk, null, 'no .qqw given');
  const s2 = await W.witnesses(w.hash, net.f, w.proof); assert.equal(s2.rows[0].slhOk, true);
  // a .qqw from another signing of the same photo does not match this record
  const other = W.witness(k1, photo, { t: T + 1 });
  assert.equal((await W.witnesses(w.hash, net.f, other.proof)).rows[0].slhOk, null);
  // not a co-sign, not a message
  assert.equal((await CS.signers(w.hash, net.f)).rows.length, 0);
  assert.equal((await MS.list(k1, CS.fileAddress(w.hash), { f: net.f })).length, 0);
  const a = await B.byAddress(A, net.f); assert.equal(a.witnessed, 1); assert.equal(a.sent, 0);
  await assert.rejects(W.prepareWitness(k1, w.proof, o(net, A)), /already recorded/);
});

test('witness: key checks before recording', async () => {
  const net = chain();
  const w = W.witness(k1, photo, { t: T });
  await assert.rejects(W.prepareWitness(k1, w.proof, o(net, A)), /no Quantaquill key/);
  await B.send(await MS.prepareKey(k2, o(net, A)));
  await assert.rejects(W.prepareWitness(k1, w.proof, o(net, A)), /different key/);
  await assert.rejects(W.prepareWitness(k2, w.proof, o(net, A)), /signed with key/);
});

test('witness: copied, forged or revoked records do not count', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(k3, o(net, R)));
  const w = W.witness(k1, photo, { t: T });
  // R posts A's record under its own address
  await B.send(await B.prepare(B.callSend(CS.fileAddress(w.hash), W.witnessPayload(w.proof)), o(net, R)));
  // A's record with the time changed
  const ed = W.witnessPayload(w.proof); ed[43] ^= 1;
  await B.send(await B.prepare(B.callSend(CS.fileAddress(w.hash), ed), o(net, A)));
  const s = await W.witnesses(w.hash, net.f, w.proof);
  assert.equal(s.valid, 0); assert.ok(s.rows.every((r) => r.status === null && r.slhOk !== true));
  // signed after revoking the key
  await B.send(await MS.prepareRevoke([k1], o(net, A)));
  await B.send(await B.prepare(B.callSend(CS.fileAddress(w.hash), W.witnessPayload(w.proof)), o(net, A)));
  const s2 = await W.witnesses(w.hash, net.f);
  assert.equal(s2.valid, 0); assert.equal(s2.rows[2].status, 'revoked');
});

test('witness: a device clock far ahead of the block is flagged', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  const future = Date.UTC(2099, 0, 1), w = W.witness(k1, photo, { t: future });
  await B.send(await W.prepareWitness(k1, w.proof, o(net, A)));
  const s = await W.witnesses(w.hash, net.f);
  assert.equal(s.valid, 1); assert.equal(s.rows[0].ahead, true);
  const w2 = W.witness(k1, photo, { t: T });
  await B.send(await W.prepareWitness(k1, w2.proof, o(net, A)));
  assert.equal((await W.witnesses(w.hash, net.f)).rows[1].ahead, false);
});
