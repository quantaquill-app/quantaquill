import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.js';
import * as F from '../src/files.js';

const alice = C.identity(C.newSeed()), bob = C.identity(C.newSeed()), eve = C.identity(C.newSeed());
const rnd = (n) => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return b; };

test('a file sealed to yourself opens byte for byte', () => {
  const data = rnd(2.5 * F.CHUNK | 0);
  const s = F.sealFile(alice, [alice], data, { name: 'deed.pdf', type: 'application/pdf' });
  const o = F.openFile(alice, s);
  assert.equal(o.meta.name, 'deed.pdf'); assert.equal(o.meta.type, 'application/pdf');
  assert.equal(F.fileHash(o.data), F.fileHash(data)); assert.equal(o.signed, true);
  assert.equal(C.signerId(o.fromPk), C.signerId(alice.sigPk));
});
test('empty and exact-chunk files work', () => {
  for (const n of [0, 1, F.CHUNK, F.CHUNK + 1]) { const d = rnd(n); assert.equal(F.fileHash(F.openFile(bob, F.sealFile(alice, [bob], d, { name: 'x' })).data), F.fileHash(d)); }
});
test('every recipient can open, others cannot', () => {
  const s = F.sealFile(alice, [alice, bob], rnd(1000), { name: 'a' });
  F.openFile(alice, s); F.openFile(bob, s);
  assert.throws(() => F.openFile(eve, s), /not sealed to your key/);
});
test('any changed byte is caught', () => {
  const s = F.sealFile(alice, [bob], rnd(3000), { name: 'a' });
  for (const i of [9, 200, s.length - 4000, s.length - 10]) { const t = s.slice(); t[i] ^= 1; assert.throws(() => F.openFile(bob, t)); }
});
test('cut short or padded files are refused', () => {
  const s = F.sealFile(alice, [bob], rnd(5000), { name: 'a' });
  assert.throws(() => F.openFile(bob, s.subarray(0, s.length - 1)), /damaged|cut short/);
  assert.throws(() => F.openFile(bob, new Uint8Array([...s, 0])), /damaged|cut short/);
});
test('a re-signed file by someone else shows their key, not the sender', () => {
  const s = F.sealFile(eve, [bob], rnd(10), { name: 'a' });
  assert.notEqual(C.signerId(F.openFile(bob, s).fromPk), C.signerId(alice.sigPk));
});
test('names are cleaned', () => {
  assert.equal(F.safeName('../../etc/passwd'), 'passwd'); assert.equal(F.safeName('a\u0000b.txt'), 'ab.txt'); assert.equal(F.safeName(''), 'file');
});
test('not a sealed file', () => { assert.throws(() => F.inspectFile(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9])), /not a Quantaquill/); });

// ---- 0.7: SLH-DSA (FIPS 205) second signature ----
test('v2 hash-signed roundtrip', () => {
  const bytes = rnd(F.CHUNK + 333);
  const s = F.sealFile(alice, [alice, bob], bytes, { name: 'h.bin', hash: true });
  const i = F.inspectFile(s);
  assert.equal(i.meta.v, 2); assert.equal(i.signed, true); assert.equal(i.hashSigned, true);
  assert.deepEqual(i.hashPk, alice.hashPk);
  assert.deepEqual(F.openFile(bob, s).data, bytes);
});
test('v2: a flipped bit in the SLH-DSA signature is refused', () => {
  const s = F.sealFile(alice, [alice], rnd(500), { hash: true });
  s[s.length - 100] ^= 1;
  assert.equal(F.inspectFile(s).hashSigned, false);
  assert.throws(() => F.openFile(alice, s), /SLH-DSA/);
});
test('v2: swapping in another hash key is refused', () => {
  const s = F.sealFile(alice, [alice], rnd(500), { hash: true });
  const t = F.sealFile(bob, [alice], rnd(500), { hash: true });
  // graft bob's SLH-DSA signature onto alice's file: digest differs, so it must fail
  const u = new Uint8Array(s); u.set(t.subarray(t.length - 17088), u.length - 17088);
  assert.equal(F.inspectFile(u).hashSigned, false);
});
test('v1 files still open, v1 size unchanged', () => {
  const bytes = rnd(1000);
  const s = F.sealFile(alice, [alice], bytes);
  assert.equal(F.inspectFile(s).meta.v, 1); assert.equal(F.inspectFile(s).hashSigned, null);
  assert.deepEqual(F.openFile(alice, s).data, bytes);
  assert.equal(F.sealFile(alice, [alice], bytes, { hash: true }).length - s.length > 17088, true);
});
test('key card: new 3200-byte card and old 3168-byte card give the same fingerprint', () => {
  assert.equal(alice.card.length, 3200);
  const n = C.parseCard(C.b64u(alice.card)), o = C.parseCard(C.b64u(alice.card.subarray(0, 3168)));
  assert.equal(n.id, alice.id); assert.equal(o.id, alice.id);
  assert.deepEqual(n.hashPk, alice.hashPk); assert.equal(o.hashPk, null);
  assert.match(C.hashId(alice.hashPk), /^H-[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
});
