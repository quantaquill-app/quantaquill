import test from 'node:test';
import assert from 'node:assert/strict';
import * as M from '../src/move.js';

const A = '0x1111111111111111111111111111111111111111'; // exposed, moving from
const B = '0x2222222222222222222222222222222222222222'; // fresh
const C = '0x3333333333333333333333333333333333333333'; // has sent on Base
const K = '0x4444444444444444444444444444444444444444'; // contract on Arbitrum
const RPC = { 'ethereum-rpc': 'eth', 'base-rpc': 'base', 'arbitrum-one-rpc': 'arb', 'optimism-rpc': 'op', 'rpc.mainnet.chain.robinhood.com': 'rh' };
const chainOf = (url) => Object.entries(RPC).find(([k]) => url.includes(k))[1];

// A fake network: state per chain, records eth_call / eth_estimateGas requests.
function net({ balance = 10n ** 18n, gas = 21000n, price = 10n ** 9n, down = [], failCall = false } = {}) {
  const calls = [];
  const f = async (url, opt) => {
    const ch = chainOf(url), body = JSON.parse(opt.body);
    const one = ({ id, method, params }) => {
      calls.push({ ch, method, params });
      if (down.includes(ch)) return { id, error: { message: 'down' } };
      const a = params?.[0]?.toLowerCase?.() || params?.[0]?.from;
      if (method === 'eth_getTransactionCount') return { id, result: a === C && ch === 'base' ? '0x3' : a === A ? '0x5' : '0x0' };
      if (method === 'eth_getCode') return { id, result: a === K && ch === 'arb' ? '0x6080' : '0x' };
      if (method === 'eth_getBalance') return { id, result: '0x' + (a === A ? balance : 0n).toString(16) };
      if (method === 'eth_gasPrice') return { id, result: '0x' + price.toString(16) };
      if (method === 'eth_estimateGas') return { id, result: '0x' + gas.toString(16) };
      if (method === 'eth_call') return failCall ? { id, error: { message: 'insufficient funds' } } : { id, result: '0x' };
      if (method === 'eth_getTransactionReceipt') return { id, result: { status: '0x1', blockNumber: '0x10' } };
      return { id, error: { message: 'no ' + method } };
    };
    const out = Array.isArray(body) ? body.map(one) : { jsonrpc: '2.0', ...one(body) };
    return { ok: true, status: 200, json: async () => out };
  };
  return { f, calls };
}
// A fake wallet.
function wallet({ acct = A, chain = 1, refuseSwitch = false } = {}) {
  const sent = [];
  const eth = {
    chain,
    async request({ method, params }) {
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [acct];
      if (method === 'eth_chainId') return '0x' + eth.chain.toString(16);
      if (method === 'wallet_switchEthereumChain') { if (refuseSwitch) throw Object.assign(new Error('nope'), { code: 4001 }); eth.chain = parseInt(params[0].chainId, 16); return null; }
      if (method === 'eth_sendTransaction') { sent.push(params[0]); return '0x' + 'ab'.repeat(32); }
      throw new Error('unexpected ' + method);
    },
  };
  return { eth, sent };
}

test('chains: ids, names and explorer links', () => {
  assert.equal(M.chainInfo('base').id, 8453);
  assert.equal(M.chainInfo('Robinhood Chain').hex, '0x1237');
  assert.equal(M.txLink('arb', '0xab'), 'https://arbiscan.io/tx/0xab');
  assert.throws(() => M.chainInfo('Bitcoin'), /Unknown chain/);
});

test('amounts: exact ETH parsing', () => {
  assert.equal(M.parseEth('0.25'), 25n * 10n ** 16n);
  assert.equal(M.parseEth('1'), 10n ** 18n);
  assert.equal(M.parseEth('0.000000000000000001'), 1n);
  assert.throws(() => M.parseEth('1e18'), /like 0.25/);
  assert.throws(() => M.parseEth('0'), /more than 0/);
});

test('fee plan: exact on Ethereum, headroom on rollups', () => {
  assert.deepEqual(M.gasPlan(21000n, 10n), { gas: 21000n, gasPrice: 12n, fee: 252000n });
  const r = M.gasPlan(500000n, 1000n);
  assert.equal(r.gas, 600000n); assert.equal(r.gasPrice, 1101n);
});

test('value: everything minus the fee, or a set amount that fits', () => {
  assert.equal(M.planValue(1000n, 'max', 100n), 900n);
  assert.throws(() => M.planValue(100n, 'max', 100n), /does not cover the network fee/);
  assert.equal(M.planValue(1000n, 500n, 100n), 500n);
  assert.throws(() => M.planValue(1000n, 950n, 100n), /the most you can move/);
});

test('fresh address: never sent on any chain', async () => {
  const { f } = net();
  const ok = await M.checkFresh(B, A, f);
  assert.equal(ok.ok, true); assert.equal(ok.addr, B);
  const sent = await M.checkFresh(C, A, f);
  assert.equal(sent.ok, false); assert.match(sent.why, /already signed on Base/);
  const con = await M.checkFresh(K, A, f);
  assert.equal(con.ok, false); assert.match(con.why, /smart contract on Arbitrum/);
  const burn = await M.checkFresh('0x000000000000000000000000000000000000dEaD', A, f);
  assert.equal(burn.ok, false); assert.match(burn.why, /burn address/);
  assert.equal(M.isBurn('0x0000000000000000000000000000000000000000'), true);
  assert.equal(M.isBurn(B), false);
  const self = await M.checkFresh(A, A, f);
  assert.equal(self.ok, false); assert.match(self.why, /moving from/);
});

test('fresh address: refuses while any chain is unread', async () => {
  const { f } = net({ down: ['op'] });
  const r = await M.checkFresh(B, A, f);
  assert.equal(r.ok, false); assert.match(r.why, /Could not read Optimism/);
});

test('fresh Bitcoin address: no Taproot, never spent', () => {
  const r = (type, state, funded = 0) => ({ chain: 'btc', btc: { type, state, funded } });
  assert.equal(M.freshVerdict(r('p2wpkh', 'hidden')).ok, true);
  assert.match(M.freshVerdict(r('p2wpkh', 'hidden', 2)).note, /received coins before/);
  assert.match(M.freshVerdict(r('p2tr', 'exposed')).why, /Taproot/);
  assert.match(M.freshVerdict(r('p2pkh', 'exposed')).why, /already been spent/);
  assert.match(M.freshVerdict(r('p2wpkh', null)).why, /Could not read/);
});

test('prepare: simulates the exact transfer, everything minus fee', async () => {
  const { f, calls } = net({ balance: 10n ** 18n, price: 10n ** 9n });
  const { eth } = wallet({ chain: 8453 });
  const p = await M.prepareMove({ item: { chain: 'eth', addr: A }, to: B }, { f, eth });
  assert.equal(eth.chain, 1, 'wallet switched to Ethereum');
  assert.equal(p.gas, 21000n);
  assert.equal(p.value + p.fee, 10n ** 18n);
  assert.equal(p.left, p.fee);
  assert.equal(p.tx.to, B); assert.equal(BigInt(p.tx.value), p.value);
  const sim = calls.find((c) => c.method === 'eth_call');
  assert.equal(sim.ch, 'eth'); assert.equal(sim.params[0].value, p.tx.value);
});

test('prepare: a set amount on a rollup', async () => {
  const { f } = net({ gas: 90000n });
  const { eth } = wallet({ chain: 4663 });
  const p = await M.prepareMove({ item: { chain: 'Robinhood Chain', addr: A }, to: B, amount: M.parseEth('0.1') }, { f, eth });
  assert.equal(p.value, 10n ** 17n); assert.equal(p.gas, 108000n);
  assert.equal(p.left, 10n ** 18n - 10n ** 17n);
});

test('prepare: refuses the wrong account, a used address and a failed simulation', async () => {
  await assert.rejects(M.prepareMove({ item: { chain: 'eth', addr: A }, to: B }, { f: net().f, eth: wallet({ acct: B }).eth }), /Switch it to 0x1111/);
  await assert.rejects(M.prepareMove({ item: { chain: 'eth', addr: A }, to: C }, { f: net().f, eth: wallet().eth }), /already signed/);
  await assert.rejects(M.prepareMove({ item: { chain: 'eth', addr: A }, to: B }, { f: net({ failCall: true }).f, eth: wallet().eth }), /simulation failed, so nothing was sent/);
  await assert.rejects(M.prepareMove({ item: { chain: 'base', addr: A }, to: B }, { f: net().f, eth: wallet({ refuseSwitch: true }).eth }), /Switch your wallet to Base/);
  await assert.rejects(M.prepareMove({ item: { chain: 'eth', addr: A }, to: B }, { f: net().f, eth: null }), /No browser wallet/);
  await assert.rejects(M.prepareMove({ item: { chain: 'eth', addr: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' }, to: B }, { f: net().f, eth: wallet().eth }), /ETH only/);
});

test('send: only after the same chain and account, then the receipt', async () => {
  const { f } = net();
  const w = wallet();
  const p = await M.prepareMove({ item: { chain: 'eth', addr: A }, to: B }, { f, eth: w.eth });
  const h = await M.sendMove(p);
  assert.equal(w.sent.length, 1); assert.deepEqual(w.sent[0], p.tx);
  assert.deepEqual(await M.waitMove(p, h, { f, every: 1 }), { ok: true, block: 16 });
  w.eth.chain = 10;
  await assert.rejects(M.sendMove(p), /left Ethereum/);
});
