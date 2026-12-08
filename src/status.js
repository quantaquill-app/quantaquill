// Status (0.24): is everything Quantaquill depends on working right now? Checked live, from this browser, each time
// the page is open. There is no history: Quantaquill has no server to keep one, so nothing here is a past uptime.
//   - Robinhood Chain RPC: answers, is chain 4663, and its newest block is recent
//   - QuillBook: has code on chain, and that code is the code compiled from contracts/QuillBook.sol
//   - QUILL token: has code on chain, symbol, decimals and total supply
//   - this device: the post-quantum code gives correct results here (a self-test, nothing leaves the browser)
import * as B from './book.js';
import { BYTECODE } from './quillbook.js';
import { ml_kem768_x25519 as kem } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

export const QUILL = '0x311b566423288605b008b82f6c307bb3e57d7537';
export const CONTRACTS = [
  { id: 'book', name: 'QuillBook', addr: B.BOOK, what: 'Public records: keys, notary and claim hashes, sealed messages. Holds no funds; no owner or admin.' },
  { id: 'quill', name: 'QUILL token', addr: QUILL, what: 'The QUILL token on Robinhood Chain.' },
];
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const timed = async (fn, clock) => { const t = clock(); const v = await fn(); return [v, Math.round(clock() - t)]; };
const str = (h) => { // ABI-encoded string
  const d = (h || '').replace(/^0x/, ''); if (d.length < 128) return '';
  const len = parseInt(d.slice(64, 128), 16); return new TextDecoder().decode(Uint8Array.from(d.slice(128, 128 + len * 2).match(/../g) || [], (x) => parseInt(x, 16)));
};
const fmtSupply = (wei, dec) => { const n = Number(wei / 10n ** BigInt(Math.max(0, dec - 6))) / 1e6; return Math.round(n).toLocaleString('en-US'); };

// Each check: { id, label, state: 'ok' | 'warn' | 'bad', detail, ms }
export async function chainChecks({ f = fetch, now = () => Date.now(), clock = () => performance.now() } = {}) {
  const out = [];
  // one retry on a dropped connection, so a single network blip is not reported as an outage
  const rpc = async (m, p) => { try { return await B.rpc(m, p, f); } catch { await new Promise((r) => setTimeout(r, 500)); return B.rpc(m, p, f); } };
  // 1. RPC
  let head = null;
  try {
    // 'latest' and not the number from eth_blockNumber: behind a load balancer, that block may not be on every node yet
    const [[cid, blk], ms] = await timed(() => Promise.all([rpc('eth_chainId', []), rpc('eth_getBlockByNumber', ['latest', false])]), clock);
    if (!blk) throw new Error('the RPC returned no block');
    const age = Math.max(0, Math.round(now() / 1000 - parseInt(blk.timestamp, 16)));
    head = parseInt(blk.number, 16);
    const right = parseInt(cid, 16) === B.CHAIN.id, fresh = age <= 120;
    out.push({ id: 'rpc', label: 'Robinhood Chain RPC', state: !right ? 'bad' : fresh ? 'ok' : 'warn', ms,
      detail: !right ? `It answered as chain ${parseInt(cid, 16)}, not ${B.CHAIN.id}.` : `Chain ${B.CHAIN.id} · block ${head.toLocaleString('en-US')} · ${age}s old · answered in ${ms} ms${fresh ? '' : ' · the newest block is older than 2 minutes'}` });
  } catch (e) { out.push({ id: 'rpc', label: 'Robinhood Chain RPC', state: 'bad', ms: null, detail: `No answer: ${e.message}` }); return out; }
  // 2. QuillBook: code on chain, and it is the published source
  try {
    const code = (await rpc('eth_getCode', [B.BOOK, 'latest'])).replace(/^0x/, '').toLowerCase();
    const match = code.length > 200 && BYTECODE.toLowerCase().endsWith(code); // the runtime code is the tail of the compiled bytes
    out.push({ id: 'book', label: 'QuillBook contract', state: !code ? 'bad' : match ? 'ok' : 'warn',
      detail: !code ? `No code at ${B.BOOK}.` : match ? `${code.length / 2} bytes of code at ${B.short(B.BOOK)}, byte for byte the code compiled from contracts/QuillBook.sol.` : `There is code at ${B.short(B.BOOK)}, but it is not the code compiled from contracts/QuillBook.sol.` });
  } catch (e) { out.push({ id: 'book', label: 'QuillBook contract', state: 'bad', detail: e.message }); }
  // 3. QUILL token
  try {
    const call = (data) => rpc('eth_call', [{ to: QUILL, data }, 'latest']);
    const code = await rpc('eth_getCode', [QUILL, 'latest']), sym = await call('0x95d89b41'), dec = await call('0x313ce567'), sup = await call('0x18160ddd');
    const has = code && code !== '0x', d = parseInt(dec, 16);
    out.push({ id: 'quill', label: 'QUILL token contract', state: has ? 'ok' : 'bad',
      detail: has ? `${str(sym) || 'token'} · ${d} decimals · total supply ${fmtSupply(BigInt(sup), d)} · ${B.short(QUILL)}` : `No code at ${QUILL}.` });
  } catch (e) { out.push({ id: 'quill', label: 'QUILL token contract', state: 'bad', detail: e.message }); }
  return out;
}

// Post-quantum self-test on this device: known-answer hash, and sign / verify / tamper / decrypt round trips.
export function selfTest({ clock = () => performance.now() } = {}) {
  const run = (id, label, fn) => { const t = clock(); let ok = false, detail = ''; try { [ok, detail] = fn(); } catch (e) { ok = false; detail = e.message; } return { id, label, state: ok ? 'ok' : 'bad', ms: Math.round(clock() - t), detail }; };
  const msg = new TextEncoder().encode('quantaquill status self-test');
  return [
    run('sha3', 'SHA3-256', () => { const ok = hx(sha3_256(new TextEncoder().encode('abc'))) === '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'; return [ok, ok ? 'matches the FIPS 202 test vector for "abc"' : 'does not match the FIPS 202 test vector']; }),
    run('kem', 'X-Wing (ML-KEM-768 + X25519)', () => { const k = kem.keygen(); const { cipherText, sharedSecret } = kem.encapsulate(k.publicKey); const ok = hx(kem.decapsulate(cipherText, k.secretKey)) === hx(sharedSecret); return [ok, ok ? 'a fresh key pair agrees on the same shared secret' : 'the two sides got different secrets']; }),
    run('dsa', 'ML-DSA-65 signatures', () => { const k = dsa.keygen(); const s = dsa.sign(msg, k.secretKey); const bad = msg.slice(); bad[0] ^= 1; const ok = dsa.verify(s, msg, k.publicKey) && !dsa.verify(s, bad, k.publicKey); return [ok, ok ? 'signs, verifies, and rejects a changed message' : 'a check gave the wrong answer']; }),
    run('slh', 'SLH-DSA signatures (hash-based)', () => { const k = slh.keygen(); const s = slh.sign(msg, k.secretKey); const bad = msg.slice(); bad[0] ^= 1; const ok = slh.verify(s, msg, k.publicKey) && !slh.verify(s, bad, k.publicKey); return [ok, ok ? 'signs, verifies, and rejects a changed message' : 'a check gave the wrong answer']; }),
  ];
}
