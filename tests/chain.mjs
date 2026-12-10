// A fake Robinhood Chain for tests: decodes calls to QuillBook into the events the contract emits.
import * as B from '../src/book.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const pad = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const hx = (b) => Buffer.from(b).toString('hex');
const sel = (s) => hx(keccak_256(new TextEncoder().encode(s))).slice(0, 8);
const keySel = sel('publishKey(bytes)'), sendSel = sel('send(address,bytes)'), noteSel = sel('note(bytes4,bytes32)');
// fake chain: decodes calls to QuillBook into the events the contract emits, enforcing MAX_KEY like the contract
export function chain({ t0 = 1765000000 } = {}) {
  const logs = []; let head = B.START + 10, n = 0;
  const abiBytes = (d, off) => { const o = parseInt(d.slice(off, off + 64), 16) * 2, len = parseInt(d.slice(o, o + 64), 16); return d.slice(o + 64, o + 64 + len * 2); };
  const enc = (h) => pad((h.length / 2).toString(16)) + h.padEnd(Math.ceil(h.length / 64) * 64, '0');
  function mine(tx) {
    const hash = '0x' + pad((++n).toString(16)), block = '0x' + (++head).toString(16), d = tx.data.slice(10), s = tx.data.slice(2, 10), from = tx.from.toLowerCase();
    if (s === keySel) { const b = abiBytes(d, 0); if (b.length / 2 > B.MAX_KEY) throw new Error('size'); logs.push({ topics: [B.TOPIC.key, '0x' + pad(from)], data: '0x' + pad('20') + enc(b) }); }
    else if (s === noteSel) logs.push({ topics: [B.TOPIC.note, '0x' + pad(from), '0x' + d.slice(0, 64), '0x' + d.slice(64, 128)], data: '0x' });
    else if (s === sendSel) logs.push({ topics: [B.TOPIC.message, '0x' + d.slice(0, 64), '0x' + pad(from)], data: '0x' + pad('20') + enc(abiBytes(d, 64)) });
    Object.assign(logs[logs.length - 1], { address: B.BOOK, blockNumber: block, logIndex: '0x0', transactionHash: hash, removed: false });
    return hash;
  }
  const f = async (url, opt) => {
    const { method, params } = JSON.parse(opt.body);
    const ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
    if (method === 'eth_blockNumber') return ok('0x' + head.toString(16));
    if (method === 'eth_getCode') return ok('0x6080');
    if (method === 'eth_getBlockByNumber') return ok({ timestamp: '0x' + (t0 + parseInt(params[0], 16)).toString(16) });
    if (method === 'eth_getLogs') { const q = params[0]; return ok(logs.filter((l) => q.topics.every((t, i) => t == null || l.topics[i] === t))); }
    if (method === 'eth_call') { if (params[0].data.slice(2, 10) === keySel && abiBytes(params[0].data.slice(10), 0).length / 2 > B.MAX_KEY) return ok('0x'); return ok('0x'); }
    if (method === 'eth_estimateGas') return ok('0x30000');
    if (method === 'eth_gasPrice') return ok('0x989680');
    if (method === 'eth_getBalance') return ok('0xde0b6b3a7640000');
    throw new Error('no ' + method);
  };
  return { f, logs, mine };
}
export const wallet = (net, acct) => ({ request: async ({ method, params }) => {
  if (method === 'eth_requestAccounts' || method === 'eth_accounts') return [acct];
  if (method === 'eth_chainId') return '0x1237';
  if (method === 'eth_sendTransaction') return net.mine(params[0]);
  throw new Error(method);
} });
export const o = (net, a) => ({ eth: wallet(net, a), f: net.f });
