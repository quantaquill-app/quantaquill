// 0.18 Quantum Agreements: a signer list for a file, completed by co-signs (0.16), checked against key history (0.15).
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as CS from '../src/cosign.js';
import * as AG from '../src/agreements.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const B3 = '0x4444444444444444444444444444444444444444', X = '0x5555555555555555555555555555555555555555';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9));
const kx = C.identity(new Uint8Array(32).fill(4)), eve = C.identity(new Uint8Array(32).fill(3));
const H = 'ab'.repeat(32), H2 = 'cd'.repeat(32);
const keys = async (net, pairs) => { for (const [k, a] of pairs) await B.send(await MS.prepareKey(k, o(net, a))); };

test('agreement: 2 of 3 signed, then complete; signers off the list are shown apart', async () => {
  const net = chain();
  await keys(net, [[k1, A], [k2, R], [k3, B3], [kx, X]]);
  const p = await AG.prepareAgreement(k1, H, `${A}\n${R.toUpperCase().replace('0X', '0x')}, ${B3}`, o(net, A));
  assert.deepEqual(p.signers, [A, R, B3]); assert.equal(p.address, CS.fileAddress(H));
  await B.send(p);
  let s = await AG.agreements(H, net.f);
  assert.equal(s.agreements.length, 1);
  let a = s.agreements[0];
  assert.equal(a.creatorStatus, 'current'); assert.equal(a.keyId, k1.id); assert.equal(a.done, 0); assert.equal(a.total, 3); assert.equal(a.complete, false);
  await B.send(await CS.prepareCosign(k1, H, o(net, A)));
  await B.send(await CS.prepareCosign(k2, H, o(net, R)));
  await B.send(await CS.prepareCosign(kx, H, o(net, X)));
  a = (await AG.agreements(H, net.f)).agreements[0];
  assert.equal(a.done, 2); assert.equal(a.complete, false);
  assert.deepEqual(a.required.map((x) => !!x.cosign), [true, true, false]);
  assert.deepEqual(a.others.map((r) => r.by), [X]);
  await B.send(await CS.prepareCosign(k3, H, o(net, B3)));
  s = await AG.agreements(H, net.f); a = s.agreements[0];
  assert.equal(a.done, 3); assert.equal(a.complete, true);
  // the agreement record is not a co-sign, and other files are untouched
  assert.equal(s.cosign.rows.length, 4); assert.equal((await AG.agreements(H2, net.f)).agreements.length, 0);
  assert.equal((await B.byAddress(A, net.f)).agreements, 1);
  assert.equal(B.boxKind(B.logBytes(net.logs[4].data)), 'agreement');
  // same list again from the same address is refused
  await assert.rejects(AG.prepareAgreement(k1, H, [B3, A, R], o(net, A)), /already made an agreement/);
});

test('agreement: signer list is checked; needs your published key', async () => {
  assert.throws(() => AG.parseSigners('0x123'), /not a 0x address/);
  assert.throws(() => AG.parseSigners(' \n '), /at least one/);
  assert.throws(() => AG.parseSigners(Array.from({ length: 33 }, (_, i) => '0x' + (i + 1).toString(16).padStart(40, '0'))), /up to 32/);
  assert.deepEqual(AG.parseSigners(`${A} ${A.toUpperCase().replace('0X', '0x')}`), [A]);
  const net = chain();
  await assert.rejects(AG.prepareAgreement(k1, H, [R], o(net, A)), /no Quantaquill key/);
  await keys(net, [[k1, A]]);
  await assert.rejects(AG.prepareAgreement(k2, H, [R], o(net, A)), /different key/);
  // the record is the size the format says, and reads back
  const box = AG.agreementPayload(k1, A, H, [R, B3]);
  assert.equal(box.length, 4 + 32 + 1 + 40 + 3309); assert.equal(B.boxKind(box), 'agreement');
  assert.deepEqual(AG.readAgreement(box).signers, [R, B3]);
  assert.equal(AG.readAgreement(box.slice(0, -1)), null);
});

test('agreement: a changed list, a copied record or a forged one does not count', async () => {
  const net = chain();
  await keys(net, [[k1, A], [eve, R]]);
  // R swaps a signer in A's signed record and posts it
  const box = AG.agreementPayload(k1, A, H, [A, B3]); box.set(Buffer.from(X.slice(2), 'hex'), 37 + 20);
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H), box), o(net, R)));
  // R copies A's untouched record under its own address
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H), AG.agreementPayload(k1, A, H, [A, B3])), o(net, R)));
  const s = await AG.agreements(H, net.f);
  assert.equal(s.agreements.length, 2);
  assert.ok(s.agreements.every((a) => a.creatorStatus === null && !a.valid && !a.complete));
});

test('agreement: made before a rotation still counts; after a revocation it does not', async () => {
  const net = chain();
  await keys(net, [[k1, A]]);
  await B.send(await AG.prepareAgreement(k1, H, [A], o(net, A)));
  await B.send(await MS.prepareRotation(k1, k2, o(net, A))); await B.send(await MS.prepareKey(k2, o(net, A)));
  await B.send(await CS.prepareCosign(k2, H, o(net, A)));
  let a = (await AG.agreements(H, net.f)).agreements[0];
  assert.equal(a.creatorStatus, 'earlier'); assert.equal(a.complete, true);
  await B.send(await MS.prepareRevoke([k2], o(net, A)));
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H2), AG.agreementPayload(k2, A, H2, [A])), o(net, A)));
  a = (await AG.agreements(H2, net.f)).agreements[0];
  assert.equal(a.creatorStatus, 'revoked'); assert.equal(a.valid, false); assert.equal(a.complete, false);
});
