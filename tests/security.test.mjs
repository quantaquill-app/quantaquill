// 0.23 Quantum Security: one score from 0 to 100, read-only.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as C from '../src/crypto.js';
import * as MS from '../src/messages.js';
import * as SE from '../src/security.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', Z = '0x9999999999999999999999999999999999999999';
const ka = C.identity(new Uint8Array(32).fill(7)), kb = C.identity(new Uint8Array(32).fill(8));
const pad = (h) => h.replace(/^0x/, '').padStart(64, '0');
// the test chain, plus nonce, code, balance and QUILL balance per address
function net2(acct = {}) {
  const net = chain(), f0 = net.f;
  net.f = async (url, opt) => {
    const { method, params } = JSON.parse(opt.body), a = acct[(params?.[0]?.to === SE.QUILL ? '0x' + params[0].data.slice(-40) : params?.[0])?.toLowerCase?.()] || {};
    const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
    if (method === 'eth_getTransactionCount') return ok('0x' + (a.nonce || 0).toString(16));
    if (method === 'eth_getCode' && params[0] !== B.BOOK) return ok(a.code || '0x');
    if (method === 'eth_getBalance') return ok('0x' + (a.eth || 0n).toString(16));
    if (method === 'eth_call' && params[0].to === SE.QUILL) return ok('0x' + pad((a.quill || 0n).toString(16)));
    return f0(url, opt);
  };
  net.claim = (from) => net.logs.push({ topics: [B.TOPIC.note, '0x' + pad(from.slice(2)), '0x' + B.KIND.claim.padEnd(64, '0'), '0x' + 'ab'.repeat(32)], data: '0x', address: B.BOOK, blockNumber: '0x' + (B.START + 50).toString(16), logIndex: '0x0', transactionHash: '0x' + 'cd'.repeat(32), removed: false });
  return net;
}
const dev = (x = {}) => ({ secure: true, persisted: true, hasKey: true, ...x });

test('security: a hidden wallet with a published key, a claim and a kept, locked key scores 100', async () => {
  const net = net2({ [A]: { nonce: 0, eth: 5n * 10n ** 17n } });
  await B.send(await MS.prepareKey(ka, o(net, A))); net.claim(A);
  // without a backup key: everything else passes, the backup check warns
  const w0 = await SE.walletFacts(A, { f: net.f }), r0 = SE.score({ wallet: w0, device: dev(), mineId: ka.id });
  assert.equal(r0.checks.find((c) => c.id === 'backup').state, 'warn'); assert.equal(r0.checks.find((c) => c.id === 'guard').state, 'warn'); assert.deepEqual(r0.fixes.map((c) => c.id), ['backup', 'guard']); assert.equal(r0.score, Math.round(100 * 100 / 110));
  for (const st of (await MS.prepareBackup(ka, o(net, A))).steps) await B.send(st);
  await B.send(await MS.prepareGuard(ka, o(net, A)));
  const w = await SE.walletFacts(A, { f: net.f });
  assert.equal(w.kind, 'hidden'); assert.equal(w.claims, 1); assert.equal(w.history.current.id, ka.id); assert.ok(w.history.current.backup);
  const r = SE.score({ wallet: w, device: dev(), mineId: ka.id });
  assert.equal(r.score, 100); assert.equal(r.band, 'strong'); assert.equal(r.max, 110); assert.equal(r.partial, false); assert.equal(r.fixes.length, 0);
});

test('security: a revealed wallet with funds, no claim, no key, data not kept scores low, with a fix for each', async () => {
  const net = net2({ [A]: { nonce: 12, eth: 2n * 10n ** 18n, quill: 3_000_000n * 10n ** 18n } });
  const w = await SE.walletFacts(A, { f: net.f });
  assert.equal(w.kind, 'exposed'); assert.equal(w.quill, 3_000_000n * 10n ** 18n);
  const r = SE.score({ wallet: w, device: dev({ hasKey: false, persisted: false }) });
  const by = Object.fromEntries(r.checks.map((c) => [c.id, c]));
  assert.equal(by.hidden.state, 'bad'); assert.match(by.hidden.detail, /12 transactions/);
  assert.equal(by.funds.state, 'warn'); assert.match(by.funds.detail, /2 ETH and 3,000,000 QUILL/);
  assert.equal(by.claim.got, 0); assert.equal(by.device.got, 0); assert.equal(by.published.got, 0); assert.equal(by.locked.state, 'na'); assert.equal(by.history.state, 'na');
  assert.equal(r.score, Math.round(100 * 5 / 85)); assert.equal(r.band, 'weak');
  assert.deepEqual(r.fixes.map((c) => c.id), ['hidden', 'funds', 'claim', 'device', 'published', 'persist']);
  // revealed but empty: the funds check passes
  const e = SE.score({ wallet: await SE.walletFacts(A, { f: net2({ [A]: { nonce: 3 } }).f }), device: dev() });
  assert.equal(e.checks.find((c) => c.id === 'funds').state, 'ok');
});

test('security: the published key must be the one on this device and in force; wallet-only changes are flagged', async () => {
  const net = net2({ [A]: { nonce: 1 } });
  await B.send(await MS.prepareKey(ka, o(net, A)));
  let w = await SE.walletFacts(A, { f: net.f });
  let p = SE.score({ wallet: w, device: dev(), mineId: kb.id }).checks.find((c) => c.id === 'published');
  assert.equal(p.state, 'warn'); assert.equal(p.got, 5); assert.match(p.detail, /not the key on this device/);
  // a second key published by the wallet alone: not linked by the first key
  await B.send(await MS.prepareKey(kb, o(net, A)));
  w = await SE.walletFacts(A, { f: net.f });
  const r = SE.score({ wallet: w, device: dev(), mineId: kb.id }), by = Object.fromEntries(r.checks.map((c) => [c.id, c]));
  assert.equal(by.published.got, 15); assert.equal(by.history.state, 'warn'); assert.match(by.history.detail, /wallet alone/);
});

test('security: without a wallet the score is partial; a contract has no key to reveal', async () => {
  const r = SE.score({ device: dev() });
  assert.equal(r.partial, true); assert.equal(r.max, 40); assert.equal(r.score, 100);
  assert.equal(SE.score({}).band, 'none');
  const w = await SE.walletFacts(Z, { f: net2({ [Z]: { code: '0x6080', nonce: 1 } }).f });
  const c = SE.score({ wallet: w, device: dev() });
  assert.equal(w.kind, 'contract'); assert.equal(c.checks.find((x) => x.id === 'hidden').state, 'na');
  await assert.rejects(SE.walletFacts('0x12', { f: net2().f }), /full 0x address/);
  // device facts read the browser's storage answer
  assert.deepEqual(await SE.deviceFacts({ nav: { storage: { persisted: async () => true } }, hasKey: true, secure: true }), { secure: true, persisted: true, hasKey: true });
  assert.equal((await SE.deviceFacts({ nav: {}, secure: false })).persisted, null);
});
