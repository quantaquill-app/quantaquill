// 0.24 Status: live checks against the chain, and the post-quantum self-test.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as ST from '../src/status.js';
import * as B from '../src/book.js';
import { BYTECODE } from '../src/quillbook.js';

const runtime = BYTECODE.slice(BYTECODE.indexOf('f3fe') + 4); // the code the constructor returns
const word = (n) => n.toString(16).padStart(64, '0');
const abiStr = (s) => '0x' + word(32) + word(s.length) + Buffer.from(s).toString('hex').padEnd(64, '0');
function rpc({ chain = 4663, age = 5, book = '0x' + runtime, quill = '0x6080' } = {}) {
  const now = 1_800_000_000;
  return { now: () => now * 1000, f: async (url, opt) => {
    const { method, params } = JSON.parse(opt.body), ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
    if (method === 'eth_chainId') return ok('0x' + chain.toString(16));
    if (method === 'eth_blockNumber') return ok('0x7d2b7a0');
    if (method === 'eth_getBlockByNumber') return ok({ number: '0x7d2b7a0', timestamp: '0x' + (now - age).toString(16) });
    if (method === 'eth_getCode') return ok(params[0] === B.BOOK ? book : quill);
    if (method === 'eth_call') { const d = params[0].data; return ok(d === '0x95d89b41' ? abiStr('QUILL') : d === '0x313ce567' ? '0x' + word(18) : '0x' + word(997_000_000n * 10n ** 18n)); }
    throw new Error(method);
  } };
}
const by = (r) => Object.fromEntries(r.map((c) => [c.id, c]));

test('status: all good when the chain answers, QuillBook matches its source and QUILL has code', async () => {
  const n = rpc(), r = by(await ST.chainChecks({ f: n.f, now: n.now }));
  assert.equal(r.rpc.state, 'ok'); assert.match(r.rpc.detail, /Chain 4663 · block 131,250,080 · 5s old/);
  assert.equal(r.book.state, 'ok'); assert.match(r.book.detail, /byte for byte/);
  assert.equal(r.quill.state, 'ok'); assert.match(r.quill.detail, /QUILL · 18 decimals · total supply 997,000,000/);
});

test('status: says so when something is off', async () => {
  let n = rpc({ age: 600 }); assert.equal(by(await ST.chainChecks({ f: n.f, now: n.now })).rpc.state, 'warn');
  n = rpc({ chain: 1 }); const r = await ST.chainChecks({ f: n.f, now: n.now }); assert.equal(r[0].state, 'bad'); assert.match(r[0].detail, /chain 1, not 4663/);
  n = rpc({ book: '0x6080604052' }); assert.equal(by(await ST.chainChecks({ f: n.f, now: n.now })).book.state, 'warn');
  n = rpc({ book: '0x' }); assert.equal(by(await ST.chainChecks({ f: n.f, now: n.now })).book.state, 'bad');
  const down = await ST.chainChecks({ f: async () => { throw new Error('offline'); } });
  assert.equal(down.length, 1); assert.equal(down[0].state, 'bad');
});

test('status: post-quantum self-test passes', () => {
  const r = ST.selfTest({ clock: () => Date.now() });
  assert.deepEqual(r.map((c) => c.id), ['sha3', 'kem', 'dsa', 'slh']); assert.ok(r.every((c) => c.state === 'ok'), JSON.stringify(r));
});
