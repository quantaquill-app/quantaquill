import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.js';
import * as F from '../src/files.js';

const id = () => C.identity(C.newSeed());
const owner = id(), g1 = id(), g2 = id(), g3 = id(), heir = id(), eve = id();
const rnd = (n) => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return b; };

test('shamir: any k of n rebuild the secret, fewer do not', () => {
  const sec = rnd(32);
  for (const [k, n] of [[2, 3], [3, 5], [2, 2], [4, 10]]) {
    const sh = F.split(sec, k, n);
    assert.equal(sh.length, n);
    assert.deepEqual(F.combine([sh[n - 1], sh[0], ...sh.slice(1, k - 1)], k), sec);
    assert.throws(() => F.combine(sh.slice(0, k - 1), k), /needs/);
    assert.throws(() => F.combine([sh[0], sh[0]], 2), /different/);
  }
});
test('a guardian file: owner opens directly; heir opens with 2 of 3 released shares', () => {
  const data = rnd(F.CHUNK + 777);
  const s = F.sealFile(owner, [owner], data, { name: 'will.pdf', hash: true, guardians: { need: 2, keys: [g1, g2, g3] } });
  assert.equal(F.fileHash(F.openFile(owner, s).data), F.fileHash(data));
  // the heir alone can't
  assert.throws(() => F.openFile(heir, s), (e) => e.code === 'guardians' && e.guardian === -1 && /2 of 3/.test(e.message));
  // a guardian alone can't either, and is told so
  assert.throws(() => F.openFile(g2, s), (e) => e.code === 'guardians' && e.guardian === 1);
  const r1 = F.releaseShare(g1, s, heir), r3 = F.releaseShare(g3, s, heir);
  assert.equal(r1.index, 0); assert.equal(r3.index, 2);
  const info = F.inspectFile(s);
  const a = F.readRelease(heir, r1.text, info), b = F.readRelease(heir, r3.text, info);
  assert.equal(a.signer, C.signerId(g1.sigPk));
  assert.throws(() => F.openFile(heir, s, { shares: [a.share] }), /needs 2 different/);
  const o = F.openFile(heir, s, { shares: [a.share, b.share] });
  assert.equal(F.fileHash(o.data), F.fileHash(data)); assert.equal(o.meta.name, 'will.pdf');
  // a release is only for the person it was made for
  assert.throws(() => F.readRelease(eve, r1.text, info), /not sealed to your key/);
});
test('owner can leave themselves out; then even the owner needs the guardians', () => {
  const s = F.sealFile(owner, [], rnd(100), { name: 'x', guardians: { need: 2, keys: [g1, g2] } });
  assert.throws(() => F.openFile(owner, s), (e) => e.code === 'guardians');
  const sh = [F.guardianShare(g1, s).share, F.guardianShare(g2, s).share];
  assert.equal(F.openFile(owner, s, { shares: sh }).meta.name, 'x');
});
test('shares from another file are refused; wrong shares do not open', () => {
  const s1 = F.sealFile(owner, [owner], rnd(50), { name: 'a', guardians: { need: 2, keys: [g1, g2, g3] } });
  const s2 = F.sealFile(owner, [owner], rnd(50), { name: 'b', guardians: { need: 2, keys: [g1, g2, g3] } });
  const r = F.releaseShare(g1, s2, heir);
  assert.throws(() => F.readRelease(heir, r.text, F.inspectFile(s1)), /another file/);
  const wrong = [F.guardianShare(g1, s2).share, F.guardianShare(g2, s1).share];
  assert.throws(() => F.openFile(heir, s1, { shares: wrong }), /do not open this file/);
});
test('guardian slots are bound: tampering is caught, rules are checked', () => {
  const s = F.sealFile(owner, [owner], rnd(50), { name: 'a', guardians: { need: 2, keys: [g1, g2, g3] } });
  const t = s.slice(); t[t.length - 4000] ^= 1; assert.throws(() => F.guardianShare(g1, t), /changed|damaged/);
  assert.throws(() => F.guardianShare(eve, s), /not a guardian/);
  assert.throws(() => F.sealFile(owner, [owner], rnd(5), { guardians: { need: 2, keys: [g1] } }), /at least 2/);
  assert.throws(() => F.sealFile(owner, [owner], rnd(5), { guardians: { need: 3, keys: [g1, g2] } }), /from 2 to 2/);
  assert.throws(() => F.sealFile(owner, [owner], rnd(5), { guardians: { need: 2, keys: [g1, g1] } }), /twice/);
  assert.throws(() => F.guardianShare(g1, F.sealFile(owner, [owner], rnd(5), { name: 'p' })), /no guardians/);
});
test('many files with guardians', () => {
  const s = F.sealFiles(owner, [], [{ name: 'a.txt', bytes: rnd(10) }, { name: 'b.txt', bytes: rnd(10) }], { guardians: { need: 2, keys: [g1, g2, g3] } });
  const o = F.openFile(heir, s, { shares: [F.guardianShare(g2, s).share, F.guardianShare(g3, s).share] });
  assert.equal(F.unbundle(o.data).length, 2); assert.equal(o.meta.files, 2); assert.equal(o.guard.k, 2);
});
