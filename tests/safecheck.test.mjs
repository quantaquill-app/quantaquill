import test from 'node:test';
import assert from 'node:assert/strict';
import * as Q from '../src/safecheck.js';

test('parses EVM and every Bitcoin address type', () => {
  assert.deepEqual(Q.parseAddress('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045'), { chain: 'evm', addr: '0xd8da6bf26964af9d7eed9e03e53415d37aa96045', type: 'account' });
  assert.equal(Q.parseAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').type, 'p2pkh');
  assert.equal(Q.parseAddress('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy').type, 'p2sh');
  assert.equal(Q.parseAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').type, 'p2wpkh');
  assert.equal(Q.parseAddress('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4').type, 'p2wpkh');
  assert.equal(Q.parseAddress('bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3').type, 'p2wsh');
  assert.equal(Q.parseAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0').type, 'p2tr');
});

test('rejects typos and bad checksums', () => {
  assert.throws(() => Q.parseAddress('0x1234'), /42 characters/);
  assert.throws(() => Q.parseAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb'), /does not check out/);
  assert.throws(() => Q.parseAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5'), /does not check out/);
  assert.throws(() => Q.parseAddress('Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), /does not check out/);
  assert.throws(() => Q.parseAddress('hello'), /Paste an 0x address/);
});

test('list: dedupes, keeps errors per line, caps at 10', () => {
  const l = Q.parseList('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045\n0xd8da6bf26964af9d7eed9e03e53415d37aa96045, nope');
  assert.equal(l.length, 2); assert.ok(l[1].error);
  const many = Array.from({ length: 11 }, (_, i) => '0x' + String(i).padStart(40, '0')).join('\n');
  assert.throws(() => Q.parseList(many), /Up to 10/);
});

test('EVM: nonce, EIP-7702 delegation and contracts', () => {
  assert.equal(Q.classifyEvm('0x0', '0x').state, 'hidden');
  assert.equal(Q.classifyEvm('0x5', '0x').state, 'exposed');
  assert.match(Q.classifyEvm('0x1', '0x').why, /1 transaction sent/);
  const d = Q.classifyEvm('0x0', '0xef01005a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d');
  assert.equal(d.state, 'exposed'); assert.equal(d.delegate, '0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d');
  assert.equal(Q.classifyEvm('0x1', '0x6080604052').state, 'contract');
});

test('Bitcoin: taproot is always exposed, others when spent', () => {
  const st = (spent, funded = 1) => ({ chain_stats: { spent_txo_count: spent, funded_txo_count: funded, funded_txo_sum: 5000, spent_txo_sum: 0 }, mempool_stats: { spent_txo_count: 0, funded_txo_count: 0 } });
  assert.equal(Q.classifyBtc('p2tr', st(0)).state, 'exposed');
  assert.equal(Q.classifyBtc('p2wpkh', st(0)).state, 'hidden');
  assert.equal(Q.classifyBtc('p2wpkh', st(2)).state, 'exposed');
  assert.match(Q.classifyBtc('p2sh', st(1)).why, /script and its keys/);
  const mp = st(0); mp.mempool_stats.spent_txo_count = 1;
  assert.equal(Q.classifyBtc('p2pkh', mp).state, 'exposed', 'a spend waiting in the mempool already reveals the key');
});

test('verdict across chains, with a fake network', async () => {
  const fake = async (url, o) => {
    const b = JSON.parse(o.body); const sent = url.includes('base') ? '0x3' : '0x0';
    return { ok: true, status: 200, json: async () => b.map((x) => ({ jsonrpc: '2.0', id: x.id, result: x.method === 'eth_getCode' ? '0x' : sent })) };
  };
  const r = await Q.checkEvm('0x' + '1'.repeat(40), fake);
  assert.equal(Q.verdict(r), 'exposed');
  assert.equal(r.chains.find((c) => c.id === 'base').state, 'exposed');
  const quiet = async (url, o) => ({ ok: true, status: 200, json: async () => JSON.parse(o.body).map((x) => ({ id: x.id, result: x.method === 'eth_getCode' ? '0x' : '0x0' })) });
  assert.equal(Q.verdict(await Q.checkEvm('0x' + '2'.repeat(40), quiet)), 'hidden');
  const half = async (url, o) => url.includes('optimism') ? { ok: false, status: 500 } : quiet(url, o);
  assert.equal(Q.verdict(await Q.checkEvm('0x' + '3'.repeat(40), half)), 'hidden-partial');
  const down = async () => { throw new Error('offline'); };
  assert.equal(Q.verdict(await Q.checkBtc('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'p2wpkh', down)), 'unknown');
  assert.equal(Q.verdict(await Q.checkBtc('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'p2tr', down)), 'exposed');
});

test('0.10 value at risk: balances, one key across EVM chains, contracts, unread chains', async () => {
  assert.equal(Q.fmtEth('1240000000000000000'), '1.24 ETH');
  assert.equal(Q.fmtEth('0'), '0 ETH');
  assert.equal(Q.fmtEth('1'), '<0.000001 ETH');
  assert.equal(Q.fmtBtc(5200000), '0.052 BTC');
  assert.equal(Q.fmtEth('12345000000000000000000'), '12,345 ETH');
  // sent only on Base, holds ETH on Ethereum: the Ethereum balance is exposed too (same key)
  const bal = { eth: '0xde0b6b3a7640000', base: '0x6f05b59d3b20000', arbitrum: '0x0', optimism: '0x0', robinhood: '0x0' };
  const fake = async (url, o) => {
    if (url.includes('optimism')) return { ok: false, status: 500 };
    const k = Object.keys(bal).find((x) => url.includes(x));
    const code = url.includes('arbitrum') ? '0x6080' : '0x';
    return { ok: true, status: 200, json: async () => JSON.parse(o.body).map((x) => ({ id: x.id, result: x.method === 'eth_getCode' ? code : x.method === 'eth_getBalance' ? (url.includes('arbitrum') ? '0x1bc16d674ec80000' : bal[k]) : url.includes('base') ? '0x2' : '0x0' })) };
  };
  const r = await Q.checkEvm('0x' + '4'.repeat(40), fake);
  const q = Q.valueAtRisk([r]);
  assert.equal(q.totals.exposed.ETH, 1500000000000000000n, 'Ethereum 1 + Base 0.5 behind the exposed key');
  assert.equal(q.totals.contract.ETH, 2000000000000000000n, 'Arbitrum contract balance kept apart');
  assert.deepEqual(q.unread.map((h) => h.chain), ['Optimism']);
  assert.deepEqual(q.moveFirst.map((h) => h.chain), ['Ethereum', 'Base']);
  assert.equal(q.moveFirst[0].own, false, 'Ethereum never sent, exposed through Base');
  // Bitcoin: confirmed balance only; hidden address counts as hidden
  const st = (spent, f, s, mf = 0) => ({ chain_stats: { spent_txo_count: spent, funded_txo_count: 2, funded_txo_sum: f, spent_txo_sum: s }, mempool_stats: { spent_txo_count: 0, funded_txo_count: mf ? 1 : 0, funded_txo_sum: mf, spent_txo_sum: 0 } });
  const b1 = { chain: 'btc', addr: 'bc1qa', btc: Q.classifyBtc('p2wpkh', st(1, 300000, 100000, 7000)) };
  const b2 = { chain: 'btc', addr: 'bc1qb', btc: Q.classifyBtc('p2wpkh', st(0, 50000, 0)) };
  const q2 = Q.valueAtRisk([r, b1, b2, { input: 'x', error: 'bad' }]);
  assert.equal(q2.totals.exposed.BTC, 200000n); assert.equal(q2.totals.hidden.BTC, 50000n); assert.equal(q2.pendingBtc, 7000n);
  assert.equal(Q.fmtPair(q2.totals.exposed), '1.5 ETH + 0.002 BTC');
  assert.match(Q.summary([r, b1]), /Behind an exposed key: 1.5 ETH \+ 0.002 BTC/);
  // hidden EVM key: balances count as hidden
  const quiet = async (url, o) => ({ ok: true, status: 200, json: async () => JSON.parse(o.body).map((x) => ({ id: x.id, result: x.method === 'eth_getBalance' ? '0x10' : x.method === 'eth_getCode' ? '0x' : '0x0' })) });
  const h = Q.valueAtRisk([await Q.checkEvm('0x' + '5'.repeat(40), quiet)]);
  assert.equal(h.totals.hidden.ETH, 80n); assert.equal(h.totals.exposed.ETH, 0n); assert.equal(h.moveFirst.length, 0);
});
