// Sealed tips. QUILL moves on Robinhood Chain with a plain ERC-20 transfer you sign in your own wallet
// (simulated first, no approval needed). The note and the transaction proof travel in a sealed link that
// only the recipient's key can open. Opening the link re-checks the transfer on chain.
import { QUILL } from './holder.js';
import { rpc, CHAIN } from './notary.js';

const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
export const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(s);
const word = (x) => x.replace(/^0x/, '').toLowerCase().padStart(64, '0');

// "12.5" -> wei (18 decimals), exact, no floats
export function toWei(s) {
  s = String(s).trim();
  if (!/^\d+(\.\d{1,18})?$/.test(s)) throw new Error('Enter an amount like 1000 or 12.5.');
  const [w, f = ''] = s.split('.');
  const v = BigInt(w) * 10n ** 18n + BigInt((f + '0'.repeat(18)).slice(0, 18));
  if (v <= 0n) throw new Error('The amount must be more than 0.');
  return v;
}
export const fmt = (wei) => { const n = BigInt(wei); const w = n / 10n ** 18n, f = (n % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, ''); return w.toLocaleString('en-US') + (f ? '.' + f.slice(0, 6) : ''); };

async function ensureChain(eth) {
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) === CHAIN.id) return;
  try { await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: CHAIN.hex }] }); }
  catch (e) { throw new Error('Switch your wallet to Robinhood Chain and try again.'); }
}

// prepare -> simulate -> you sign
export async function prepare(to, amountWei) {
  if (!isAddr(to)) throw new Error('Enter the recipient wallet address (0x and 40 characters).');
  const eth = globalThis.ethereum;
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [from] = await eth.request({ method: 'eth_requestAccounts' });
  if (from.toLowerCase() === to.toLowerCase()) throw new Error('That is your own address.');
  await ensureChain(eth);
  const bal = BigInt(await rpc('eth_call', [{ to: QUILL, data: '0x70a08231' + word(from) }, 'latest']));
  if (bal < amountWei) throw new Error(`This wallet holds ${fmt(bal)} QUILL.`);
  const tx = { from, to: QUILL, value: '0x0', data: '0xa9059cbb' + word(to) + amountWei.toString(16).padStart(64, '0') };
  const ok = await rpc('eth_call', [tx, 'latest']); // simulation: transfer must return true
  if (BigInt(ok || '0x0') !== 1n) throw new Error('The simulation failed. Nothing was sent.');
  const [gas, price] = await Promise.all([rpc('eth_estimateGas', [tx]), rpc('eth_gasPrice', [])]);
  return { eth, from: from.toLowerCase(), tx: { ...tx, gas: '0x' + (BigInt(gas) * 13n / 10n).toString(16) }, cost: BigInt(gas) * BigInt(price) };
}
export const send = (p) => p.eth.request({ method: 'eth_sendTransaction', params: [p.tx] });

// Find the QUILL Transfer(from, to, amount) in the receipt.
export async function check(tip) {
  const rc = await rpc('eth_getTransactionReceipt', [tip.tx]);
  if (!rc) return { ok: false, why: 'The transaction is not on chain yet. Try again in a minute.' };
  if (rc.status !== '0x1') return { ok: false, why: 'The transaction failed on chain. No QUILL moved.' };
  const hit = rc.logs.find((l) => l.address.toLowerCase() === QUILL && l.topics[0] === TRANSFER
    && l.topics[1] === '0x' + word(tip.from) && l.topics[2] === '0x' + word(tip.to) && BigInt(l.data) === BigInt(tip.amount));
  return hit ? { ok: true, block: parseInt(rc.blockNumber, 16) } : { ok: false, why: 'This transaction does not contain the QUILL transfer the note describes.' };
}
