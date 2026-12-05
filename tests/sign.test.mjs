import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.js';
import * as G from '../src/sign.js';

const alice = C.identity(new Uint8Array(32).fill(7));
const eve = C.identity(new Uint8Array(32).fill(9));
const doc = new TextEncoder().encode('Contract v3. Both parties agree.\n'.repeat(400));

test('sign and check a file', () => {
  const s = G.signFile(alice, doc, { name: 'contract.pdf' });
  assert.equal(s.length, 8 + new DataView(s.buffer, s.byteOffset + 4, 4).getUint32(0) + 3309 + 17088);
  const r = G.checkSignature(s, doc);
  assert.equal(r.ok, true); assert.equal(r.dsaOk, true); assert.equal(r.slhOk, true); assert.equal(r.fileOk, true);
  assert.equal(r.id, alice.id); assert.equal(r.hashId, C.hashId(alice.hashPk));
  assert.equal(r.meta.name, 'contract.pdf'); assert.equal(r.meta.size, doc.length);
});

test('one changed byte in the file fails', () => {
  const s = G.signFile(alice, doc, { name: 'contract.pdf' });
  const bad = doc.slice(); bad[123] ^= 1;
  const r = G.checkSignature(s, bad);
  assert.equal(r.fileOk, false); assert.equal(r.ok, false); assert.equal(r.dsaOk, true);
});

test('signatures checked without the file: fileOk is null, never ok', () => {
  const r = G.checkSignature(G.signFile(alice, doc), null);
  assert.equal(r.fileOk, null); assert.equal(r.ok, false); assert.equal(r.dsaOk && r.slhOk, true);
});

test('tampered ML-DSA or SLH-DSA signature fails separately', () => {
  const s = G.signFile(alice, doc);
  const a = s.slice(); a[a.length - 17088 - 100] ^= 1;
  const ra = G.checkSignature(a, doc); assert.equal(ra.dsaOk, false); assert.equal(ra.slhOk, true); assert.equal(ra.ok, false);
  const b = s.slice(); b[b.length - 50] ^= 1;
  const rb = G.checkSignature(b, doc); assert.equal(rb.dsaOk, true); assert.equal(rb.slhOk, false); assert.equal(rb.ok, false);
});

test('swapping in another key card breaks both signatures', () => {
  const s = G.signFile(alice, doc);
  const hl = new DataView(s.buffer, s.byteOffset + 4, 4).getUint32(0);
  const meta = JSON.parse(new TextDecoder().decode(s.subarray(8, 8 + hl)));
  meta.card = C.b64u(eve.card);
  const h2 = new TextEncoder().encode(JSON.stringify(meta));
  const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, h2.length);
  const forged = C.concat(G.MAGIC, len, h2, s.subarray(8 + hl));
  const r = G.checkSignature(forged, doc);
  assert.equal(r.id, eve.id); assert.equal(r.dsaOk, false); assert.equal(r.slhOk, false); assert.equal(r.ok, false);
});

test('rejects files that are not signatures, cut short, or from keys without SLH-DSA', () => {
  assert.throws(() => G.checkSignature(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), doc), /not a Quantaquill signature/);
  const s = G.signFile(alice, doc);
  assert.throws(() => G.checkSignature(s.subarray(0, s.length - 1), doc), /cut short/);
  assert.throws(() => G.signFile({ ...alice, hashSk: null }, doc), /no SLH-DSA/);
});
