// Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.js';

const alice = C.identity(C.newSeed()), bob = C.identity(C.newSeed()), eve = C.identity(C.newSeed());

test('keys have the documented sizes', () => {
  assert.equal(alice.kemPk.length, 1216); // X-Wing public key: ML-KEM-768 (1184) + X25519 (32)
  assert.equal(alice.sigPk.length, 1952); // ML-DSA-65 public key
  assert.equal(alice.hashPk.length, 32); // SLH-DSA-SHA2-128f public key (since 0.7)
  assert.equal(alice.card.length, 3200); // 1216 + 1952 + 32
});

test('the same seed always gives the same keys', () => {
  const again = C.identity(alice.seed);
  assert.equal(again.id, alice.id);
  assert.deepEqual(again.kemPk, alice.kemPk);
  assert.deepEqual(again.sigPk, alice.sigPk);
});

test('a recipient opens what was sealed to them', () => {
  const env = C.seal(alice, [bob], { text: 'hello ✓' });
  const o = C.open(bob, env);
  assert.equal(o.payload.text, 'hello ✓');
  assert.equal(o.signed, true);
  assert.equal(C.signerId(o.fromPk), C.signerId(alice.sigPk));
});

test('every recipient of a group envelope can open it', () => {
  const env = C.seal(alice, [alice, bob, eve], { text: 'group' });
  for (const k of [alice, bob, eve]) assert.equal(C.open(k, env).payload.text, 'group');
});

test('someone who is not a recipient cannot open it', () => {
  const env = C.seal(alice, [bob], { text: 'secret' });
  assert.throws(() => C.open(eve, env), /not sealed to your key/);
});

test('changing any single byte is detected', () => {
  const env = C.unb64u(C.seal(alice, [bob], { text: 'do not touch' }));
  for (const i of [3, 10, 200, 1500, env.length - 3400, env.length - 10]) {
    const b = env.slice(); b[i] ^= 1;
    assert.throws(() => C.open(bob, C.b64u(b)));
  }
});

test('the signed header carries the capsule open date', () => {
  const openAt = Date.UTC(2030, 0, 1);
  const e = C.inspect(C.seal(alice, [bob], { text: 'later' }, { kind: 'capsule', openAt }));
  assert.equal(e.meta.openAt, openAt);
  assert.equal(e.signed, true);
});

test('envelope sizes match what the site says', () => {
  const e = C.inspect(C.seal(alice, [bob], { text: 'Meet me at nine.' }));
  assert.equal(e.slots[0].length, 1180); // 1120 KEM ciphertext + 12 nonce + 48 wrapped key
  assert.ok(e.size > 6500 && e.size < 8000, `size ${e.size}`);
});

test('key cards round-trip and reject garbage', () => {
  assert.equal(C.parseCard(C.b64u(bob.card)).id, bob.id);
  assert.throws(() => C.parseCard('abc'), /not a key card/);
});

test('the passphrase lock opens with the right passphrase only', async () => {
  const locked = await C.lockSeed(alice.seed, 'correct horse battery');
  assert.deepEqual(await C.unlockSeed(locked, 'correct horse battery'), alice.seed);
  await assert.rejects(C.unlockSeed(locked, 'wrong'), /Wrong passphrase/);
});
