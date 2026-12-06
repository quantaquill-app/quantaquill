// Quantum Safe Check: is a wallet's public key already on a public chain?
//
// Wallets today sign with ECDSA or Schnorr on secp256k1. Shor's algorithm on a large enough quantum
// computer could recover a private key from its public key. Most addresses are a hash of the public key,
// so the key itself stays hidden until the wallet signs something that goes on chain.
//
//   EVM (Ethereum, Base, Arbitrum, Optimism, Robinhood Chain): nonce > 0 means the account has sent a
//   transaction, so its public key can be recovered from that signature. Code 0xef0100… is an EIP-7702
//   delegation, which the account also signed. Other code means a smart contract, which has no key.
//   Bitcoin: P2PKH (1…), P2WPKH (bc1q…, 42 chars), P2SH (3…) and P2WSH (bc1q…, 62 chars) reveal the key
//   or script when coins are spent from them. Taproot (bc1p…) puts the public key in the address itself.
//
// Read-only: public data from public RPCs. Nothing is signed and no wallet is connected.
import { sha256 } from '@noble/hashes/sha2.js';

export const EVM = [
  { id: 'eth', name: 'Ethereum', rpc: 'https://ethereum-rpc.publicnode.com' },
  { id: 'base', name: 'Base', rpc: 'https://base-rpc.publicnode.com' },
  { id: 'arb', name: 'Arbitrum', rpc: 'https://arbitrum-one-rpc.publicnode.com' },
  { id: 'op', name: 'Optimism', rpc: 'https://optimism-rpc.publicnode.com' },
  { id: 'rh', name: 'Robinhood Chain', rpc: 'https://rpc.mainnet.chain.robinhood.com' },
];
export const BTC_API = ['https://mempool.space/api', 'https://blockstream.info/api'];
export const MAX_ADDRS = 10;

// ---------- address parsing ----------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58check(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) return null; n = n * 58n + BigInt(i); }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  for (const c of s) { if (c !== '1') break; out.unshift(0); }
  const b = Uint8Array.from(out);
  if (b.length !== 25) return null;
  const ck = sha256(sha256(b.subarray(0, 21)));
  for (let i = 0; i < 4; i++) if (ck[i] !== b[21 + i]) return null;
  return b;
}
const CS = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; let c = 1;
  for (const x of v) { const b = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((b >>> i) & 1) c ^= G[i]; }
  return c >>> 0;
}
function segwit(s) {
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) return null;
  s = s.toLowerCase();
  if (!s.startsWith('bc1') || s.length < 14 || s.length > 90) return null;
  const d = []; for (const c of s.slice(3)) { const i = CS.indexOf(c); if (i < 0) return null; d.push(i); }
  const hrp = [...'bc'].map((c) => c.charCodeAt(0) >> 5).concat([0], [...'bc'].map((c) => c.charCodeAt(0) & 31));
  const pm = polymod(hrp.concat(d));
  const ver = d[0];
  if (!((ver === 0 && pm === 1) || (ver > 0 && pm === 0x2bc830a3))) return null; // bech32 for v0, bech32m for v1+
  let acc = 0, bits = 0; const prog = [];
  for (const x of d.slice(1, -6)) { acc = (acc << 5) | x; bits += 5; while (bits >= 8) { bits -= 8; prog.push((acc >> bits) & 255); } }
  if (bits >= 5 || ((acc << (8 - bits)) & 255)) return null;
  if (ver === 0 && prog.length !== 20 && prog.length !== 32) return null;
  if (ver === 1 && prog.length !== 32) return null;
  if (ver > 1) return null;
  return { ver, len: prog.length };
}

// Returns { chain: 'evm'|'btc', addr, type } or throws a plain-English error.
export function parseAddress(input) {
  const s = String(input).trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) return { chain: 'evm', addr: s.toLowerCase(), type: 'account' };
  if (/^0x/i.test(s)) throw new Error('An 0x address has 42 characters: 0x and 40 letters or digits.');
  if (/^bc1/i.test(s)) {
    const w = segwit(s); if (!w) throw new Error('This bc1 address does not check out. Copy it again.');
    const type = w.ver === 1 ? 'p2tr' : w.len === 20 ? 'p2wpkh' : 'p2wsh';
    return { chain: 'btc', addr: s.toLowerCase(), type };
  }
  if (/^[13]/.test(s)) {
    const b = b58check(s); if (!b) throw new Error('This Bitcoin address does not check out. Copy it again.');
    if (b[0] === 0) return { chain: 'btc', addr: s, type: 'p2pkh' };
    if (b[0] === 5) return { chain: 'btc', addr: s, type: 'p2sh' };
    throw new Error('This is not a Bitcoin mainnet address.');
  }
  throw new Error('Paste an 0x address or a Bitcoin address (1…, 3… or bc1…).');
}
export function parseList(text) {
  const parts = String(text).split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  const seen = new Set(), out = [];
  for (const p of parts) {
    let r; try { r = parseAddress(p); } catch (e) { r = { input: p, error: e.message }; }
    const k = r.addr || p; if (seen.has(k)) continue; seen.add(k); out.push(r);
  }
  if (out.length > MAX_ADDRS) throw new Error(`Up to ${MAX_ADDRS} addresses at a time.`);
  return out;
}

// ---------- classification (pure, no network) ----------
export const BTC_TYPE = { p2pkh: 'Legacy (1…)', p2sh: 'Script hash (3…)', p2wpkh: 'Native SegWit (bc1q…)', p2wsh: 'SegWit script (bc1q…)', p2tr: 'Taproot (bc1p…)' };

// One EVM chain: nonce and code as returned by the RPC.
export function classifyEvm(nonceHex, code) {
  const sent = parseInt(nonceHex, 16) || 0;
  const c = String(code || '0x').toLowerCase();
  if (c.startsWith('0xef0100') && c.length === 48) return { state: 'exposed', sent, why: 'EIP-7702 delegation, signed by this key' + (sent ? ` · ${sent} sent` : ''), delegate: '0x' + c.slice(8) };
  if (c !== '0x') return { state: 'contract', sent, why: 'smart contract, no private key of its own' };
  if (sent > 0) return { state: 'exposed', sent, why: `${sent} transaction${sent === 1 ? '' : 's'} sent` };
  return { state: 'hidden', sent: 0, why: 'never sent a transaction' };
}

// Bitcoin: the address type and mempool.space/esplora stats.
export function classifyBtc(type, st) {
  const spent = (st?.chain_stats?.spent_txo_count || 0) + (st?.mempool_stats?.spent_txo_count || 0);
  const funded = (st?.chain_stats?.funded_txo_count || 0) + (st?.mempool_stats?.funded_txo_count || 0);
  const bal = (st?.chain_stats?.funded_txo_sum || 0) - (st?.chain_stats?.spent_txo_sum || 0);
  const pend = (st?.mempool_stats?.funded_txo_sum || 0) - (st?.mempool_stats?.spent_txo_sum || 0);
  const base = st ? { type, spent, funded, sats: bal, pendingSats: pend } : { type, spent, funded };
  if (type === 'p2tr') return { ...base, state: 'exposed', why: 'Taproot puts the public key in the address itself' };
  if (spent > 0) return { ...base, state: 'exposed', why: `coins spent from it ${spent} time${spent === 1 ? '' : 's'}, which reveals the ${type === 'p2sh' || type === 'p2wsh' ? 'script and its keys' : 'public key'}` };
  return { ...base, state: 'hidden', why: funded ? 'has received coins but never spent any' : 'no activity yet' };
}

// Overall verdict for one address from its per-chain results.
export function verdict(r) {
  if (r.chain === 'btc') return r.btc?.state === 'exposed' ? 'exposed' : r.btc?.state === 'hidden' ? 'hidden' : 'unknown';
  const ok = r.chains.filter((c) => c.state);
  if (ok.some((c) => c.state === 'exposed')) return 'exposed';
  if (ok.some((c) => c.state === 'contract')) return 'contract';
  if (ok.length === 0) return 'unknown';
  return ok.length === r.chains.length ? 'hidden' : 'hidden-partial';
}

export function advice(r) {
  const v = verdict(r);
  if (v === 'exposed') {
    if (r.chain === 'btc' && r.btc.type === 'p2tr') return 'Not a danger today: no quantum computer can do this yet. For long-term savings, many people prefer a fresh bc1q address that has never spent, and keep it receive-only.';
    return 'Not a danger today: no quantum computer can do this yet. For long-term savings, use a fresh address that has never sent anything and keep it receive-only. Use a different wallet for daily sending.';
  }
  if (v === 'hidden' || v === 'hidden-partial') return 'Keep it that way: use a separate wallet for daily sending. Signing a message or a login with this wallet can also reveal the key, and this check cannot see that.';
  if (v === 'contract') return 'A smart contract (for example a multisig or smart wallet) has no private key of its own. Check the wallets that own it.';
  return 'Could not read the chain right now. Try again in a minute.';
}

// ---------- network ----------
async function rpcBatch(url, calls, f = fetch) {
  const body = calls.map(([method, params], i) => ({ jsonrpc: '2.0', id: i + 1, method, params }));
  for (let i = 0; ; i++) {
    const r = await f(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (r.status === 429 && i < 3) { await new Promise((s) => setTimeout(s, 800 * 2 ** i)); continue; }
    if (!r.ok) throw new Error('RPC ' + r.status);
    const j = await r.json();
    if (!Array.isArray(j)) throw new Error(j?.error?.message || 'RPC error');
    const by = Object.fromEntries(j.map((x) => [x.id, x]));
    return body.map((b) => { const x = by[b.id]; if (!x || x.error) throw new Error(x?.error?.message || 'RPC error'); return x.result; });
  }
}
export async function checkEvm(addr, f = fetch) {
  const chains = await Promise.all(EVM.map(async (c) => {
    try {
      const [nonce, code, bal] = await rpcBatch(c.rpc, [['eth_getTransactionCount', [addr, 'latest']], ['eth_getCode', [addr, 'latest']], ['eth_getBalance', [addr, 'latest']]], f);
      return { id: c.id, name: c.name, ...classifyEvm(nonce, code), wei: BigInt(bal || '0x0').toString() };
    } catch { return { id: c.id, name: c.name, state: null, why: 'could not read this chain right now' }; }
  }));
  return { chain: 'evm', addr, chains };
}
export async function checkBtc(addr, type, f = fetch) {
  let last;
  for (const api of BTC_API) {
    try {
      const r = await f(`${api}/address/${addr}`);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return { chain: 'btc', addr, btc: classifyBtc(type, await r.json()), source: new URL(api).host };
    } catch (e) { last = e; }
  }
  if (type === 'p2tr') return { chain: 'btc', addr, btc: classifyBtc(type, null), source: 'address format' };
  return { chain: 'btc', addr, btc: { type, state: null, why: 'could not read Bitcoin right now' }, error: last?.message };
}
export function check(parsed, f = fetch) {
  return parsed.chain === 'evm' ? checkEvm(parsed.addr, f) : checkBtc(parsed.addr, parsed.type, f);
}

// ---------- Quantum Value at Risk (0.10) ----------
// Native balances only (ETH on the five EVM chains, BTC on Bitcoin), read from the same calls as the check.
// No prices: amounts are shown in the coin itself.
//
// One EVM private key controls the same 0x address on every EVM chain. So once its public key is out on
// any chain, the balance on every chain is behind an exposed key, even where the account never sent.
// A chain where the address holds contract code is left out: that balance is not held by this key alone.
// Bitcoin: confirmed balance (funded minus spent). Unconfirmed amounts are reported apart, not added.
const ETH_DEC = 18n, BTC_DEC = 8n;
export function fmtUnits(v, dec, max = 6) {
  v = BigInt(v); const neg = v < 0n; if (neg) v = -v;
  const base = 10n ** dec, whole = v / base;
  let frac = (v % base).toString().padStart(Number(dec), '0').slice(0, max).replace(/0+$/, '');
  if (whole === 0n && !frac && v > 0n) return (neg ? '-' : '') + '<0.' + '0'.repeat(max - 1) + '1';
  return (neg ? '-' : '') + whole.toLocaleString('en-US') + (frac ? '.' + frac : '');
}
export const fmtEth = (wei) => fmtUnits(wei, ETH_DEC) + ' ETH';
export const fmtBtc = (sats) => fmtUnits(sats, BTC_DEC, 8) + ' BTC';

// Holdings for one checked address: [{ addr, chain, coin, amount (base units, string), risk }]
// risk: 'exposed' | 'hidden' | 'contract' | 'unknown'
export function holdings(r) {
  const out = [];
  if (r.chain === 'btc') {
    const b = r.btc || {};
    if (b.sats == null) out.push({ addr: r.addr, chain: 'Bitcoin', coin: 'BTC', amount: null, risk: 'unknown' });
    else out.push({ addr: r.addr, chain: 'Bitcoin', coin: 'BTC', amount: String(b.sats), pending: String(b.pendingSats || 0), risk: b.state || 'unknown' });
    return out;
  }
  const v = verdict(r);
  const keyOut = r.chains.some((c) => c.state === 'exposed');
  for (const c of r.chains) {
    if (!c.state || c.wei == null) { out.push({ addr: r.addr, chain: c.name, coin: 'ETH', amount: null, risk: 'unknown' }); continue; }
    const risk = c.state === 'contract' ? 'contract' : keyOut ? 'exposed' : v === 'hidden' || v === 'hidden-partial' ? 'hidden' : 'unknown';
    out.push({ addr: r.addr, chain: c.name, coin: 'ETH', amount: c.wei, risk, own: c.state === 'exposed' });
  }
  return out;
}

// Totals across every checked address, plus the order to move exposed holdings in (largest first, per coin).
export function valueAtRisk(results) {
  const sum = () => ({ ETH: 0n, BTC: 0n });
  const t = { exposed: sum(), hidden: sum(), contract: sum() };
  const all = [], unread = [];
  let pendingBtc = 0n;
  for (const r of results) {
    if (r.error) continue;
    for (const h of holdings(r)) {
      if (h.amount == null) { unread.push(h); continue; }
      const a = BigInt(h.amount);
      if (t[h.risk]) t[h.risk][h.coin] += a;
      if (h.pending && h.risk === 'exposed') pendingBtc += BigInt(h.pending);
      all.push(h);
    }
  }
  const moveFirst = all.filter((h) => h.risk === 'exposed' && BigInt(h.amount) > 0n)
    .sort((a, b) => (a.coin !== b.coin ? (a.coin === 'BTC' ? -1 : 1) : BigInt(b.amount) > BigInt(a.amount) ? 1 : BigInt(b.amount) < BigInt(a.amount) ? -1 : 0));
  return { totals: t, moveFirst, unread, pendingBtc, holdings: all };
}
export function fmtCoin(coin, amount) { return coin === 'BTC' ? fmtBtc(amount) : fmtEth(amount); }
export function fmtPair(p) {
  const s = [];
  if (p.ETH > 0n) s.push(fmtEth(p.ETH));
  if (p.BTC > 0n) s.push(fmtBtc(p.BTC));
  return s.length ? s.join(' + ') : '0';
}

// Plain-text summary for copying.
export function summary(results) {
  const L = ['Quantum Safe Check · quantaquill.com/check', ''];
  for (const r of results) {
    const v = verdict(r);
    L.push(`${r.addr}: ${v === 'hidden-partial' ? 'HIDDEN (some chains not read)' : v.toUpperCase()}`);
    if (r.chain === 'evm') for (const c of r.chains) L.push(`  ${c.name}: ${c.state || 'not read'} · ${c.why}`);
    else L.push(`  Bitcoin ${BTC_TYPE[r.btc.type]}: ${r.btc.why}`);
  }
  const q = valueAtRisk(results);
  L.push('', 'Quantum Value at Risk (native balances, no prices)');
  L.push(`  Behind an exposed key: ${fmtPair(q.totals.exposed)}`);
  L.push(`  Behind a hidden key:   ${fmtPair(q.totals.hidden)}`);
  if (q.totals.contract.ETH > 0n) L.push(`  In smart contracts:    ${fmtPair(q.totals.contract)}`);
  if (q.unread.length) L.push(`  Not read: ${q.unread.map((h) => h.chain).join(', ')}`);
  if (q.moveFirst.length) { L.push('  Move first:'); q.moveFirst.forEach((h, i) => L.push(`   ${i + 1}. ${fmtCoin(h.coin, h.amount)} on ${h.chain} · ${h.addr}`)); }
  L.push('', 'Read-only. Signed messages and other chains are not covered.');
  return L.join('\n');
}
