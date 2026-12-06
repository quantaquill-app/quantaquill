// Move to a fresh address (0.11): the last step after Quantum Safe Check (0.9) and Quantum Value at Risk (0.10).
//
// An exposed address has its public key on chain. A fresh address that has never sent anything still has its
// public key behind a hash. Moving the balance there is a plain ETH transfer, signed in your own wallet:
//   1. The fresh address is checked on all five EVM chains: never sent, no EIP-7702 delegation, no contract.
//   2. Quantaquill prepares the transfer and simulates it on the chain's public RPC (eth_call + eth_estimateGas),
//      and shows the network fee.
//   3. You sign in your wallet. Quantaquill never sees or holds a key.
// Bitcoin cannot be signed here: the page gives a step-by-step guide and checks the fresh Bitcoin address.
// A fresh address stays hidden only until it sends. Then its key is out too.
import { EVM, checkEvm, checkBtc, parseAddress, fmtEth } from './safecheck.js';

export const CHAINS = {
  eth: { id: 1, hex: '0x1', explorer: 'https://etherscan.io' },
  base: { id: 8453, hex: '0x2105', explorer: 'https://basescan.org' },
  arb: { id: 42161, hex: '0xa4b1', explorer: 'https://arbiscan.io' },
  op: { id: 10, hex: '0xa', explorer: 'https://optimistic.etherscan.io' },
  rh: { id: 4663, hex: '0x1237', explorer: 'https://robinhoodchain.blockscout.com' },
};
export function chainInfo(key) {
  const c = EVM.find((x) => x.id === key || x.name === key);
  if (!c || !CHAINS[c.id]) throw new Error('Unknown chain.');
  return { key: c.id, name: c.name, rpc: c.rpc, ...CHAINS[c.id] };
}
export const txLink = (key, hash) => `${chainInfo(key).explorer}/tx/${hash}`;
export const short = (a) => a.slice(0, 6) + '…' + a.slice(-4);
const hex = (n) => '0x' + BigInt(n).toString(16);

// "0.25" -> wei, exact, no floats
export function parseEth(s) {
  s = String(s).trim();
  if (!/^\d+(\.\d{1,18})?$/.test(s)) throw new Error('Enter an amount in ETH, like 0.25.');
  const [w, f = ''] = s.split('.');
  const v = BigInt(w) * 10n ** 18n + BigInt((f + '0'.repeat(18)).slice(0, 18));
  if (v <= 0n) throw new Error('The amount must be more than 0.');
  return v;
}

// Burn addresses never sent anything either, so they would pass as "fresh". Anything sent there is gone.
const BURN = new Set(['0x0000000000000000000000000000000000000000', '0x000000000000000000000000000000000000dead', '0xdead000000000000000042069420694206942069']);
export const isBurn = (a) => BURN.has(a) || /^0x0{16}/.test(a) || /^0xdead0{8}/.test(a);

// ---------- is the destination really fresh? (pure) ----------
// r: the result of checkEvm(to) or checkBtc(to). Returns { ok, why, note? }.
export function freshVerdict(r, from) {
  if (r.chain === 'btc') {
    const b = r.btc || {};
    if (b.type === 'p2tr') return { ok: false, why: 'Taproot (bc1p…) puts the public key in the address itself. Use a new bc1q… address from your wallet.' };
    if (!b.state) return { ok: false, why: 'Could not read Bitcoin right now. Check again in a minute.' };
    if (b.state === 'exposed') return { ok: false, why: 'Coins have already been spent from this address, so its key is out. Use a new receive address.' };
    return { ok: true, why: 'Never spent from. Its public key is still behind a hash.', note: b.funded ? 'It has received coins before. That is fine as long as it never spends.' : '' };
  }
  if (from && r.addr === from.toLowerCase()) return { ok: false, why: 'That is the address you are moving from.' };
  if (isBurn(r.addr)) return { ok: false, why: 'This is a burn address: nobody holds its key, and anything sent there is gone for good. Use a new address from your own wallet.' };
  const unread = r.chains.filter((c) => !c.state).map((c) => c.name);
  if (unread.length) return { ok: false, why: `Could not read ${unread.join(', ')} just now. Check again, so every chain is covered before you move.` };
  const sent = r.chains.filter((c) => c.state === 'exposed').map((c) => c.name);
  if (sent.length) return { ok: false, why: `This address has already signed on ${sent.join(', ')}, so its public key is out. Use one that has never sent anything.` };
  const code = r.chains.filter((c) => c.state === 'contract').map((c) => c.name);
  if (code.length) return { ok: false, why: `This is a smart contract on ${code.join(', ')}. It is controlled by other keys, which this check cannot see. Use a plain address that has never sent anything.` };
  const holds = r.chains.some((c) => BigInt(c.wei || '0') > 0n);
  return { ok: true, why: 'Never sent a transaction on any of the five chains. Its public key is still behind a hash.', note: holds ? 'It already holds some ETH. That is fine: receiving does not reveal the key.' : '' };
}

export async function checkFresh(input, from, f = fetch) {
  const p = parseAddress(input);
  const r = p.chain === 'evm' ? await checkEvm(p.addr, f) : await checkBtc(p.addr, p.type, f);
  return { ...freshVerdict(r, from), chain: p.chain, addr: p.addr, result: r };
}

// ---------- amounts (pure) ----------
// Gas limit: a plain transfer on Ethereum is exactly 21,000. Rollups add a data fee that moves a little,
// so their estimate gets 20% headroom. Gas price gets 10% headroom. Unused fee stays in the old address.
export function gasPlan(estimate, price) {
  const e = BigInt(estimate), p = BigInt(price);
  const gas = e === 21000n ? e : (e * 12n) / 10n;
  const gasPrice = (p * 11n) / 10n + 1n;
  return { gas, gasPrice, fee: gas * gasPrice };
}
export function planValue(balance, amount, fee) {
  const bal = BigInt(balance), f = BigInt(fee);
  if (amount === 'max') {
    const v = bal - f;
    if (v <= 0n) throw new Error(`This address holds ${fmtEth(bal)}, which does not cover the network fee (${fmtEth(f)}).`);
    return v;
  }
  const v = BigInt(amount);
  if (v <= 0n) throw new Error('The amount must be more than 0.');
  if (v + f > bal) throw new Error(`This address holds ${fmtEth(bal)}. With the network fee, the most you can move is ${bal > f ? fmtEth(bal - f) : '0 ETH'}.`);
  return v;
}

// ---------- network ----------
async function call(url, method, params, f = fetch) {
  for (let i = 0; ; i++) {
    const r = await f(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    if (r.status === 429 && i < 3) { await new Promise((s) => setTimeout(s, 800 * 2 ** i)); continue; }
    if (!r.ok) throw new Error('The public RPC answered ' + r.status + '. Try again in a minute.');
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || 'RPC error');
    return j.result;
  }
}

async function ensureChain(eth, c) {
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) === c.id) return;
  try { await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: c.hex }] }); }
  catch (e) {
    const missing = e && (e.code === 4902 || /unrecognized|not added|unknown chain/i.test(e.message || ''));
    if (missing && c.key === 'rh') {
      await eth.request({ method: 'wallet_addEthereumChain', params: [{ chainId: c.hex, chainName: c.name, rpcUrls: [c.rpc], nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, blockExplorerUrls: [c.explorer] }] });
    } else throw new Error(missing ? `Add ${c.name} to your wallet, then try again.` : `Switch your wallet to ${c.name} and try again.`);
  }
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) !== c.id) throw new Error(`Switch your wallet to ${c.name} and try again.`);
}

// prepare -> simulate. Returns everything the page shows before you sign.
// item: { chain: 'eth'|'base'|'arb'|'op'|'rh' (or its name), addr: from }, to: fresh 0x address, amount: 'max' or wei
export async function prepareMove({ item, to, amount = 'max' }, { f = fetch, eth = globalThis.ethereum } = {}) {
  const c = chainInfo(item.chain);
  const from = String(item.addr).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(from)) throw new Error('Quantaquill can move ETH only. Bitcoin is moved in your Bitcoin wallet.');
  const fresh = await checkFresh(to, from, f);
  if (fresh.chain !== 'evm') throw new Error('Paste an 0x address to move ETH to.');
  if (!fresh.ok) throw new Error(fresh.why);
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with the wallet that holds this address.');
  const [acct] = await eth.request({ method: 'eth_requestAccounts' });
  if (!acct || acct.toLowerCase() !== from) throw new Error(`Your wallet is on ${acct ? short(acct) : 'no account'}. Switch it to ${short(from)}, the address you are moving from.`);
  await ensureChain(eth, c);
  const [bal, price, est] = await Promise.all([
    call(c.rpc, 'eth_getBalance', [from, 'latest'], f),
    call(c.rpc, 'eth_gasPrice', [], f),
    call(c.rpc, 'eth_estimateGas', [{ from, to: fresh.addr, value: '0x1' }], f),
  ]);
  const g = gasPlan(est, price);
  const value = planValue(bal, amount, g.fee);
  const tx = { from, to: fresh.addr, value: hex(value), gas: hex(g.gas), gasPrice: hex(g.gasPrice) };
  // Simulation: the exact transfer must go through on the chain as it is now.
  try { await call(c.rpc, 'eth_call', [tx, 'latest'], f); await call(c.rpc, 'eth_estimateGas', [{ from, to: fresh.addr, value: tx.value }], f); }
  catch (e) { throw new Error('The simulation failed, so nothing was sent: ' + (e.message || 'unknown error')); }
  return { eth, chain: c, from, to: fresh.addr, value, balance: BigInt(bal), gas: g.gas, gasPrice: g.gasPrice, fee: g.fee, left: BigInt(bal) - value, tx, fresh };
}

// You sign in your wallet. Checks the wallet is still on the right chain and account first.
export async function sendMove(p) {
  if (parseInt(await p.eth.request({ method: 'eth_chainId' }), 16) !== p.chain.id) throw new Error(`Your wallet left ${p.chain.name}. Prepare again.`);
  const [acct] = await p.eth.request({ method: 'eth_accounts' });
  if (!acct || acct.toLowerCase() !== p.from) throw new Error('Your wallet switched accounts. Prepare again.');
  return p.eth.request({ method: 'eth_sendTransaction', params: [p.tx] });
}

export async function waitMove(p, hash, { f = fetch, tries = 80, every = 1500 } = {}) {
  for (let i = 0; i < tries; i++) {
    const r = await call(p.chain.rpc, 'eth_getTransactionReceipt', [hash], f).catch(() => null);
    if (r) return { ok: r.status === '0x1', block: parseInt(r.blockNumber, 16) };
    await new Promise((s) => setTimeout(s, every));
  }
  return null;
}

// Plain-text Bitcoin guide (shown on the page and copied with the result).
export const BTC_STEPS = [
  'In your Bitcoin wallet, create a new receive address. Pick Native SegWit (bc1q…), not Taproot (bc1p…).',
  'Paste it here and check it: it must never have spent anything.',
  'Send the whole balance from the exposed address to it, in that wallet. Check the address on your wallet screen before you confirm.',
  'Keep the new address receive-only. The first spend from it puts its public key on chain.',
];
