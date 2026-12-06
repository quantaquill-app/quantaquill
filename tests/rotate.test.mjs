// 0.15 Quantum Key Rotation: rotate, revoke, and the key history every check runs against.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const pad = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const hx = (b) => Buffer.from(b).toString('hex');
const sel = (s) => hx(keccak_256(new TextEncoder().encode(s))).slice(0, 8);
const keySel = sel('publishKey(bytes)'), sendSel = sel('send(address,bytes)');
// fake chain: decodes calls to QuillBook into the events the contract emits, enforcing MAX_KEY like the contract
function chain() {
  const logs = []; let head = B.START + 10, n = 0;
  const abiBytes = (d, off) => { const o = parseInt(d.slice(off, off + 64), 16) * 2, len = parseInt(d.slice(o, o + 64), 16); return d.slice(o + 64, o + 64 + len * 2); };
  const enc = (h) => pad((h.length / 2).toString(16)) + h.padEnd(Math.ceil(h.length / 64) * 64, '0');
  function mine(tx) {
    const hash = '0x' + pad((++n).toString(16)), block = '0x' + (++head).toString(16), d = tx.data.slice(10), s = tx.data.slice(2, 10), from = tx.from.toLowerCase();
    if (s === keySel) { const b = abiBytes(d, 0); if (b.length / 2 > B.MAX_KEY) throw new Error('size'); logs.push({ topics: [B.TOPIC.key, '0x' + pad(from)], data: '0x' + pad('20') + enc(b) }); }
    else if (s === sendSel) logs.push({ topics: [B.TOPIC.message, '0x' + d.slice(0, 64), '0x' + pad(from)], data: '0x' + pad('20') + enc(abiBytes(d, 64)) });
    Object.assign(logs[logs.length - 1], { address: B.BOOK, blockNumber: block, logIndex: '0x0', transactionHash: hash, removed: false });
    return hash;
  }
  const f = async (url, opt) => {
    const { method, params } = JSON.parse(opt.body);
    const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
    if (method === 'eth_blockNumber') return ok('0x' + head.toString(16));
    if (method === 'eth_getCode') return ok('0x6080');
    if (method === 'eth_getBlockByNumber') return ok({ timestamp: '0x' + (1765000000 + parseInt(params[0], 16)).toString(16) });
    if (method === 'eth_getLogs') { const q = params[0]; return ok(logs.filter((l) => q.topics.every((t, i) => t == null || l.topics[i] === t))); }
    if (method === 'eth_call') { if (params[0].data.slice(2, 10) === keySel && abiBytes(params[0].data.slice(10), 0).length / 2 > B.MAX_KEY) return ok('0x'); return ok('0x'); }
    if (method === 'eth_estimateGas') return ok('0x30000');
    if (method === 'eth_gasPrice') return ok('0x989680');
    if (method === 'eth_getBalance') return ok('0xde0b6b3a7640000');
    throw new Error('no ' + method);
  };
  return { f, logs, mine };
}
const wallet = (net, acct) => ({ request: async ({ method, params }) => {
  if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [acct];
  if (method === 'eth_chainId') return '0x1237';
  if (method === 'eth_sendTransaction') return net.mine(params[0]);
  throw new Error(method);
} });
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9));
const you = C.identity(new Uint8Array(32).fill(2)), eve = C.identity(new Uint8Array(32).fill(3));
const o = (net, a) => ({ eth: wallet(net, a), f: net.f });

test('payload sizes fit the contract limit and are told apart', () => {
  const r = B.rotatePayload(k1, k2.card, A), v1 = B.revokePayload(k1.card, A, k1), v0 = B.revokePayload(k1.card, A);
  assert.equal(r.length, 3377); assert.equal(v1.length, 3346); assert.equal(v0.length, 37);
  assert.ok(B.keyPayload(k1, A).length <= B.MAX_KEY && r.length <= B.MAX_KEY);
  assert.equal(B.readRecord(A, r).type, 'rotate'); assert.equal(B.readRecord(A, v1).type, 'revoke'); assert.equal(B.readRecord(A, v0).signed, false);
  assert.equal(B.readRecord(A, B.keyPayload(k1, A)).type, 'key');
  assert.equal(B.readRecord(A, r.subarray(0, 3000)), null);
  assert.throws(() => B.rotatePayload(k1, k1.card, A), /same/);
  assert.throws(() => B.revokePayload(k1.card, A, k2), /not the key/);
});

test('rotate: the old key signs the new one over; history shows it linked', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareRotation(k1, k2, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, A)));
  const h = await B.historyOf(A, net.f);
  assert.equal(h.keys.length, 2); assert.equal(h.keys[0].linked, 'first'); assert.equal(h.keys[1].linked, 'linked');
  assert.equal(h.current.id, k2.id); assert.equal(h.rotations, 1);
  const k = await B.keyOf(A, net.f); assert.equal(k.id, k2.id); assert.equal(k.revoked, null);
  // a rotation must start from the published key
  await assert.rejects(MS.prepareRotation(k1, k3, o(net, A)), /different key published/);
});

test('rotate: a new key published by the wallet alone is shown as not linked', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, A))); // no rotation record
  assert.equal((await B.historyOf(A, net.f)).keys[1].linked, 'wallet');
  // a rotation record signed by the wrong key does not link it either
  const net2 = chain();
  await B.send(await MS.prepareKey(k1, o(net2, A)));
  const forged = B.rotatePayload(k3, k2.card, A); forged.set(B.cardHash(k1.card), 4); // claims to come from k1, signed by k3
  await B.send(await B.prepare(B.callKey(forged), o(net2, A)));
  await B.send(await MS.prepareKey(k2, o(net2, A)));
  assert.equal((await B.historyOf(A, net2.f)).keys[1].linked, 'wallet');
  // nor a rotation copied from another address
  const net3 = chain();
  await B.send(await MS.prepareKey(k1, o(net3, R)));
  await B.send(await B.prepare(B.callKey(B.rotatePayload(k1, k2.card, A)), o(net3, R)));
  await B.send(await MS.prepareKey(k2, o(net3, R)));
  assert.equal((await B.historyOf(R, net3.f)).keys[1].linked, 'wallet');
});

test('revoke: signed by the key, or by the wallet when the key is lost; nothing is sealed to a revoked key', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(you, o(net, R)));
  const p = await MS.prepareRevoke([you], o(net, R)); assert.equal(p.signed, true);
  await B.send(p);
  const k = await B.keyOf(R, net.f); assert.equal(k.revoked.signed, true);
  await assert.rejects(MS.prepareMessage(k1, R, 'hi', o(net, A)), /revoked its key/);
  await assert.rejects(MS.prepareRevoke([you], o(net, R)), /already revoked/);
  // a revoked key can't sign over to a new one
  await assert.rejects(MS.prepareRotation(you, k3, o(net, R)), /revoked/);
  // lost key: wallet-only revocation
  const net2 = chain();
  await B.send(await MS.prepareKey(k1, o(net2, A)));
  const q = await MS.prepareRevoke([], o(net2, A)); assert.equal(q.signed, false);
  await B.send(q);
  assert.equal((await B.keyOf(A, net2.f)).revoked.signed, false);
  // a new key after that is published again, unlinked
  await B.send(await MS.prepareKey(k2, o(net2, A)));
  const h = await B.historyOf(A, net2.f);
  assert.equal(h.current.id, k2.id); assert.equal(h.current.revoked, null); assert.equal(h.current.linked, 'wallet'); assert.ok(h.keys[0].revoked);
  // a revocation with a bad signature is ignored
  const net3 = chain();
  await B.send(await MS.prepareKey(k1, o(net3, A)));
  const bad = B.revokePayload(k1.card, A, k1); bad[100] ^= 1;
  await B.send(await B.prepare(B.callKey(bad), o(net3, A)));
  assert.equal((await B.keyOf(A, net3.f)).revoked, null);
});

test('a rotation record made after the old key was revoked does not link', () => {
  const rec = (payload, i) => ({ payload, block: 100 + i, time: 0, tx: '0x' + i });
  const h = B.buildHistory(A, [B.keyPayload(k1, A), B.revokePayload(k1.card, A), B.rotatePayload(k1, k2.card, A), B.keyPayload(k2, A)].map(rec));
  assert.equal(h.keys[1].linked, 'wallet');
  const g = B.buildHistory(A, [B.keyPayload(k1, A), B.rotatePayload(k1, k2.card, A), B.revokePayload(k1.card, A), B.keyPayload(k2, A)].map(rec));
  assert.equal(g.keys[1].linked, 'linked'); assert.ok(g.keys[0].revoked);
});

test('messages after a rotation: old messages still open, signer checked against the history', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(you, o(net, R)));
  await B.send(await MS.prepareKey(k1, o(net, A)));
  // A writes with k1, R receives
  await B.send(await MS.prepareMessage(k1, R, 'before', o(net, A)));
  // R rotates you -> k3, A rotates k1 -> k2
  await B.send(await MS.prepareRotation(you, k3, o(net, R))); await B.send(await MS.prepareKey(k3, o(net, R)));
  await B.send(await MS.prepareRotation(k1, k2, o(net, A))); await B.send(await MS.prepareKey(k2, o(net, A)));
  await B.send(await MS.prepareMessage(k2, R, 'after', o(net, A)));
  const r = { ...k3, old: [you] };
  const inbox = await MS.list(r, R, { f: net.f });
  const by = Object.fromEntries(inbox.map((m) => [m.text, m]));
  assert.equal(by.before.signer, 'earlier'); assert.equal(by.before.keyMatch, true);
  assert.equal(by.after.signer, 'current'); assert.equal(by.after.keyMatch, true);
  // without the old key the old message can't be opened
  assert.equal((await MS.list(k3, R, { f: net.f })).find((m) => !m.open) !== undefined, true);
  // a message signed with a key after it was revoked is flagged
  await B.send(await MS.prepareRevoke([k2], o(net, A)));
  await B.send(await B.prepare(B.callSend(R, MS.sealMessage(k2, R, await B.keyOf(R, net.f), 'late')), o(net, A)));
  const late = (await MS.list(r, R, { f: net.f })).find((m) => m.text === 'late');
  assert.equal(late.signer, 'revoked'); assert.equal(late.keyMatch, false);
  // eve's key was never A's
  assert.equal(B.signerStatus(await B.historyOf(A, net.f), eve.sigPk), null);
});
