import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as N from '../src/notary.js';
import * as C from '../src/crypto.js';

const A = '0x1111111111111111111111111111111111111111';
const R = '0x2222222222222222222222222222222222222222';
const X = '0x3333333333333333333333333333333333333333';
const pad = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const hx = (b) => Buffer.from(b).toString('hex');

// A fake Robinhood Chain with QuillBook deployed. Transactions to the book are decoded here, independently of
// book.js, and turned into the events the Solidity contract emits (see contracts/QuillBook.sol).
function chain({ span = false } = {}) {
  const logs = [], txs = {}, rcs = {};
  let head = B.START + 50, n = 0;
  const abiBytes = (d, off) => { const o = parseInt(d.slice(off, off + 64), 16) * 2, len = parseInt(d.slice(o, o + 64), 16); return d.slice(o + 64, o + 64 + len * 2); };
  const enc = (h) => pad((h.length / 2).toString(16)).padStart(64, '0') + h.padEnd(Math.ceil(h.length / 64) * 64, '0');
  function mine(tx) {
    const hash = '0x' + pad((++n).toString(16)), block = '0x' + (++head).toString(16), d = tx.data.slice(10), sel = tx.data.slice(2, 10), from = tx.from.toLowerCase();
    const out = [];
    if (tx.to === B.BOOK) {
      if (sel === keySel) out.push({ topics: [B.TOPIC.key, '0x' + pad(from)], data: '0x' + pad('20') + enc(abiBytes(d, 0)) });
      else if (sel === noteSel) out.push({ topics: [B.TOPIC.note, '0x' + pad(from), '0x' + d.slice(0, 64), '0x' + d.slice(64, 128)], data: '0x' });
      else if (sel === sendSel) out.push({ topics: [B.TOPIC.message, '0x' + d.slice(0, 64), '0x' + pad(from)], data: '0x' + pad('20') + enc(abiBytes(d, 64)) });
      else throw new Error('bad selector ' + sel);
    }
    out.forEach((l, i) => logs.push({ ...l, address: B.BOOK, blockNumber: block, logIndex: '0x' + i.toString(16), transactionHash: hash, removed: false }));
    txs[hash] = { hash, from, to: tx.to, input: tx.data, blockNumber: block };
    rcs[hash] = { status: '0x1', logs: logs.filter((l) => l.transactionHash === hash) };
    return hash;
  }
  const calls = [];
  const f = async (url, opt) => {
    const { method, params } = JSON.parse(opt.body); calls.push(method);
    const ok = (result) => ({ ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: 1, result }) });
    if (method === 'eth_blockNumber') return ok('0x' + head.toString(16));
    if (method === 'eth_getCode') return ok(params[0] === B.BOOK ? '0x6080' : '0x');
    if (method === 'eth_getBlockByNumber') return ok({ timestamp: '0x' + (1765000000 + parseInt(params[0], 16) - B.START).toString(16) });
    if (method === 'eth_getLogs') {
      const q = params[0], a = parseInt(q.fromBlock, 16), b = q.toBlock === 'latest' ? head : parseInt(q.toBlock, 16);
      if (b - a >= 10_000_000) return { ok: true, status: 200, json: async () => ({ error: { message: 'range' } }) };
      if (span) calls.push('range:' + a + '-' + b);
      return ok(logs.filter((l) => { const k = parseInt(l.blockNumber, 16); return k >= a && k <= b && q.topics.every((t, i) => t == null || l.topics[i] === t); }));
    }
    if (method === 'eth_getTransactionByHash') return ok(txs[params[0]] || null);
    if (method === 'eth_getTransactionReceipt') return ok(rcs[params[0]] || null);
    if (method === 'eth_call') return ok('0x');
    if (method === 'eth_estimateGas') return ok('0x30000');
    if (method === 'eth_gasPrice') return ok('0x989680');
    if (method === 'eth_getBalance') return ok('0xde0b6b3a7640000');
    throw new Error('no ' + method);
  };
  return { f, logs, mine, calls, setHead: (h) => { head = h; }, legacy: (from, data) => mine({ from, to: from, data }) };
}
import { keccak_256 } from '@noble/hashes/sha3.js';
const sel = (s) => hx(keccak_256(new TextEncoder().encode(s))).slice(0, 8);
const keySel = sel('publishKey(bytes)'), noteSel = sel('note(bytes4,bytes32)'), sendSel = sel('send(address,bytes)');
function wallet(net, acct) { return { request: async ({ method, params }) => {
  if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [acct];
  if (method === 'eth_chainId') return '0x1237';
  if (method === 'eth_sendTransaction') return net.mine(params[0]);
  throw new Error(method);
} }; }
const me = C.identity(new Uint8Array(32).fill(1)), you = C.identity(new Uint8Array(32).fill(2)), eve = C.identity(new Uint8Array(32).fill(3));

test('event topics and selectors match the compiled contract', () => {
  assert.equal(B.TOPIC.key, '0x7af854acd24d0aeaeb076324cf5068408d33457397919ff329b9dc1a1cee356d');
  assert.equal(B.TOPIC.note, '0x54074098bf98d207b3b8e303bc634934e61636c2b2ff41ad9da99ce843310fe0');
  assert.equal(B.TOPIC.message, '0x24cfd3ed6f64f88075a1f15540139e65963e8219cd00965c7b9ae198d4e4fc1a');
  assert.equal(B.callNote(B.KIND.notary, 'ab'.repeat(32)).slice(0, 10), '0x' + noteSel);
  assert.throws(() => B.callNote(B.KIND.notary, '00'.repeat(32)), /32-byte hash/);
  assert.throws(() => B.callSend(R, new Uint8Array(B.MAX_BOX + 1)), /too large/);
});

test('key record: proof binds the card to the owner address', () => {
  const p = B.keyPayload(me, A);
  assert.equal(p.length, 3200 + 3309);
  const k = B.readKey(A, p);
  assert.equal(k.id, me.id); assert.deepEqual(k.kemPk, me.kemPk);
  assert.equal(B.readKey(X, p), null, 'same card under another address fails');
  const bad = p.slice(); bad[10] ^= 1; assert.equal(B.readKey(A, bad), null, 'altered card fails');
});

test('lookup: notary records by address, by hash and by transaction (new and old)', async () => {
  const net = chain(), h = 'cd'.repeat(32);
  const p = await N.prepare(h).catch((e) => e); assert.ok(p instanceof Error, 'no wallet in node');
  const pp = await B.prepare(B.callNote(B.KIND.notary, h), { eth: wallet(net, A), f: net.f });
  assert.equal(pp.tx.to, B.BOOK); assert.equal(pp.tx.value, '0x0'); assert.ok(pp.enough);
  assert.ok(net.calls.includes('eth_call') && net.calls.includes('eth_estimateGas'), 'simulated before signing');
  const tx = await B.send(pp);
  const a = await B.byAddress(A, net.f);
  assert.equal(a.notes.length, 1); assert.equal(a.notes[0].hash, h); assert.equal(a.notes[0].name, 'notary'); assert.equal(a.key, null);
  const byH = await B.byHash('0x' + h, net.f); assert.equal(byH.length, 1); assert.equal(byH[0].by, A);
  const t = await B.byTx(tx, net.f); assert.ok(t.ok); assert.equal(t.records[0].hash, h);
  const old = net.legacy(X, '0x51514e31' + 'ef'.repeat(32));
  const o = await B.byTx(old, net.f); assert.ok(o.ok); assert.equal(o.records[0].legacy, true); assert.equal(o.records[0].hash, 'ef'.repeat(32));
  const any = await B.lookup(tx, net.f); assert.equal(any.type, 'tx');
  const hh = await B.lookup(h, net.f); assert.equal(hh.type, 'hash'); assert.equal(hh.notes.length, 1);
  await assert.rejects(B.lookup('hello', net.f), /Paste a 0x address/);
});

test('lookup: reads in windows the public RPC accepts', async () => {
  const net = chain({ span: true }); net.setHead(B.START + 25_000_000);
  await B.logs([B.TOPIC.note], net.f);
  const r = net.calls.filter((c) => c.startsWith('range:'));
  assert.equal(r.length, 3); for (const x of r) { const [a, b] = x.slice(6).split('-').map(Number); assert.ok(b - a < 10_000_000); }
});

test('messages: publish key, write, read; only the recipient and the sender can open it', async () => {
  const net = chain();
  // nothing published yet
  await assert.rejects(MS.prepareMessage(me, R, 'hi', { eth: wallet(net, A), f: net.f }), /not published a Quantaquill key/);
  await B.send(await MS.prepareKey(you, { eth: wallet(net, R), f: net.f }));
  await B.send(await MS.prepareKey(me, { eth: wallet(net, A), f: net.f }));
  const k = await B.keyOf(R, net.f); assert.equal(k.id, you.id);
  const p = await MS.prepareMessage(me, R, 'Meet at the usual place.', { eth: wallet(net, A), f: net.f });
  assert.equal(p.tx.to, B.BOOK); assert.ok(p.size < B.MAX_BOX);
  await B.send(p);
  const inbox = await MS.list(you, R, { f: net.f });
  assert.equal(inbox.length, 1); assert.equal(inbox[0].text, 'Meet at the usual place.'); assert.equal(inbox[0].from, A); assert.equal(inbox[0].keyMatch, true);
  const sent = await MS.list(me, A, { sent: true, f: net.f });
  assert.equal(sent[0].text, 'Meet at the usual place.'); assert.equal(sent[0].mine, true);
  const spy = await MS.list(eve, R, { f: net.f });
  assert.equal(spy[0].open, false); assert.equal(spy[0].text, undefined);
  const a = await B.byAddress(R, net.f); assert.equal(a.received, 1); assert.equal(a.key.id, you.id);
  // the chain only ever saw ciphertext
  assert.ok(!net.logs.some((l) => Buffer.from(l.data.slice(2), 'hex').includes(Buffer.from('usual place'))));
});

test('messages: a sender whose signing key differs from their published key is flagged', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(you, { eth: wallet(net, R), f: net.f }));
  await B.send(await MS.prepareKey(eve, { eth: wallet(net, X), f: net.f }));
  // X publishes eve's key but the message is signed by `me`
  const k = await B.keyOf(R, net.f);
  await B.send(await B.prepare(B.callSend(R, MS.sealMessage(me, R, k, 'hello')), { eth: wallet(net, X), f: net.f }));
  const inbox = await MS.list(you, R, { f: net.f });
  assert.equal(inbox[0].open, true); assert.equal(inbox[0].keyMatch, false);
  assert.throws(() => MS.sealMessage(me, R, k, 'x'.repeat(MS.MAX_TEXT + 1)), /up to/);
});

test('deploy transaction goes through the CREATE2 deployer with the fixed salt', () => {
  const d = B.deployTx('0x6080');
  assert.equal(d.to, B.DEPLOYER); assert.equal(d.data, B.SALT + '6080'); assert.equal(d.value, '0x0');
});
