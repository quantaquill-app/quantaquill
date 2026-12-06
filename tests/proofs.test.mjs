// 0.16 Quantum Co-sign and 0.17 Quantum Receipts, checked against the key history (0.15).
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as CS from '../src/cosign.js';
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

const B3 = '0x4444444444444444444444444444444444444444';
const H = 'ab'.repeat(32), H2 = 'cd'.repeat(32);

test('co-sign: three signers on one file, found by the file hash alone', async () => {
  const net = chain();
  for (const [k, a] of [[k1, A], [you, R], [k3, B3]]) await B.send(await MS.prepareKey(k, o(net, a)));
  for (const [k, a] of [[k1, A], [you, R], [k3, B3]]) await B.send(await CS.prepareCosign(k, H, o(net, a)));
  const s = await CS.signers(H, net.f);
  assert.equal(s.valid, 3); assert.deepEqual(s.rows.map((r) => r.by), [A, R, B3]);
  assert.ok(s.rows.every((r) => r.status === 'current')); assert.equal(s.rows[1].keyId, you.id);
  assert.equal((await CS.signers(H2, net.f)).rows.length, 0);
  // once per address
  await assert.rejects(CS.prepareCosign(k1, H, o(net, A)), /already co-signed/);
  // the file address is nobody's wallet and differs per file
  assert.notEqual(CS.fileAddress(H), CS.fileAddress(H2)); assert.equal(CS.fileAddress('0x' + H), CS.fileAddress(H.toUpperCase()));
  const a = await B.byAddress(A, net.f); assert.equal(a.cosigned, 1); assert.equal(a.sent, 0);
});

test('co-sign: needs your published key; copied or forged signatures do not count', async () => {
  const net = chain();
  await assert.rejects(CS.prepareCosign(k1, H, o(net, A)), /no Quantaquill key/);
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await assert.rejects(CS.prepareCosign(k2, H, o(net, A)), /different key/);
  await B.send(await MS.prepareKey(eve, o(net, R)));
  // R copies A's signature onto its own record
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H), CS.cosignPayload(k1, A, H)), o(net, R)));
  // R signs a different file's statement and posts it under H
  const wrong = CS.cosignPayload(eve, R, H2); wrong.set(Buffer.from(H, 'hex'), 4);
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H), wrong), o(net, R)));
  const s = await CS.signers(H, net.f);
  assert.equal(s.valid, 0); assert.ok(s.rows.every((r) => r.status === null));
});

test('co-sign: survives a rotation, flags a signature made after revocation', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await CS.prepareCosign(k1, H, o(net, A)));
  await B.send(await MS.prepareRotation(k1, k2, o(net, A))); await B.send(await MS.prepareKey(k2, o(net, A)));
  let s = await CS.signers(H, net.f);
  assert.equal(s.rows[0].status, 'earlier'); assert.equal(s.valid, 1);
  await B.send(await MS.prepareRevoke([k2], o(net, A)));
  await B.send(await B.prepare(B.callSend(CS.fileAddress(H2), CS.cosignPayload(k2, A, H2)), o(net, A)));
  s = await CS.signers(H2, net.f);
  assert.equal(s.rows[0].status, 'revoked'); assert.equal(s.valid, 0);
});

test('receipts: opened and agreed, signed by the recipient, shown to the sender', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(you, o(net, R)));
  await B.send(await MS.prepareMessage(k1, R, 'Please sign the lease by Friday.', o(net, A)));
  let inbox = await MS.list(you, R, { f: net.f });
  assert.equal(inbox.length, 1);
  await B.send(await MS.prepareReceipt(you, inbox[0], 'opened', o(net, R)));
  inbox = await MS.list(you, R, { f: net.f });
  assert.equal(inbox.length, 1, 'a receipt is not a message'); assert.equal(inbox[0].receipts[0].given, true);
  await assert.rejects(MS.prepareReceipt(you, inbox[0], 'opened', o(net, R)), /already sent/);
  await B.send(await MS.prepareReceipt(you, inbox[0], 'agreed', o(net, R)));
  const sent = await MS.list(k1, A, { sent: true, f: net.f });
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].receipts.map((r) => [r.status, r.key, r.valid]), [['opened', 'current', true], ['agreed', 'current', true]]);
  // Lookup of the message transaction shows them too
  const rec = { tx: sent[0].tx, from: A, to: R, box: B.logBytes(net.logs.find((l) => l.transactionHash === sent[0].tx).data) };
  const rs = await MS.receiptsFor(rec, net.f); assert.equal(rs.length, 2); assert.ok(rs.every((r) => r.valid));
  const ad = await B.byAddress(R, net.f); assert.equal(ad.received, 1); assert.equal(ad.receiptsGiven, 2);
});

test('receipts: wrong address, wrong message or someone else’s signature do not count', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(you, o(net, R)));
  await B.send(await MS.prepareKey(eve, o(net, B3)));
  await B.send(await MS.prepareMessage(k1, R, 'one', o(net, A)));
  const [m] = await MS.list(you, R, { f: net.f });
  await assert.rejects(MS.prepareReceipt(you, m, 'opened', o(net, B3)), /Switch your wallet/);
  assert.throws(() => MS.receiptPayload(you, R, A, m.tx, m.boxHash, 'maybe'), /opened or agreed/);
  // B3 posts a receipt for R's message, signed by eve: not from the recipient
  await B.send(await B.prepare(B.callSend(A, MS.receiptPayload(eve, B3, A, m.tx, m.boxHash, 'opened')), o(net, B3)));
  // R posts a receipt whose ciphertext hash does not match the message
  await B.send(await B.prepare(B.callSend(A, MS.receiptPayload(you, R, A, m.tx, 'ee'.repeat(32), 'agreed')), o(net, R)));
  const [s] = await MS.list(k1, A, { sent: true, f: net.f });
  assert.equal(s.receipts.length, 1); assert.equal(s.receipts[0].valid, false);
  // and a receipt is never shown as an inbox message for the sender
  assert.equal((await MS.list(k1, A, { f: net.f })).length, 0);
});
