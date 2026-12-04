// On-chain notary. The file is hashed here (SHA-256) and never leaves the device.
// Only the 32-byte hash goes on Robinhood Chain, inside a zero-value transaction you send to yourself:
// input = "QQN1" (0x51514e31) + sha256(file). No contract, no fee to us, nothing to approve.
// Anyone can check it later with the file and the transaction hash; the chain's block time is the timestamp.
import { RPC } from './holder.js';

export const CHAIN = { id: 4663, hex: '0x1237', name: 'Robinhood Chain' };
export const TAG = '51514e31'; // "QQN1"
export const MAX = 512 * 1024 * 1024;

const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export async function rpc(method, params) {
  for (let i = 0; ; i++) {
    const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    const j = r.status === 429 ? { error: { code: 429 } } : await r.json();
    if (j.error && j.error.code === 429 && i < 4) { await new Promise((s) => setTimeout(s, 800 * 2 ** i)); continue; } // public RPC rate limit
    if (j.error) throw new Error(j.error.code === 429 ? 'The public RPC is busy. Try again in a minute.' : j.error.message || 'RPC error');
    return j.result;
  }
}
export async function hashFile(file) {
  if (file.size > MAX) throw new Error('Files up to 512 MB.');
  return hx(new Uint8Array(await crypto.subtle.digest('SHA-256', await file.arrayBuffer())));
}
export const dataFor = (hash) => '0x' + TAG + hash;
export const isTx = (s) => /^0x[0-9a-fA-F]{64}$/.test(s);

async function ensureChain(eth) {
  const cur = await eth.request({ method: 'eth_chainId' });
  if (parseInt(cur, 16) === CHAIN.id) return;
  try { await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: CHAIN.hex }] }); }
  catch (e) {
    if (e && (e.code === 4902 || /unrecognized|not added|unknown chain/i.test(e.message || ''))) {
      await eth.request({ method: 'wallet_addEthereumChain', params: [{ chainId: CHAIN.hex, chainName: CHAIN.name, rpcUrls: [RPC], nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 } }] });
    } else throw e;
  }
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) !== CHAIN.id) throw new Error('Switch your wallet to Robinhood Chain and try again.');
}

// prepare -> simulate -> you sign in your wallet
export async function prepare(hash, data) {
  const eth = globalThis.ethereum;
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [from] = await eth.request({ method: 'eth_requestAccounts' });
  await ensureChain(eth);
  const tx = { from, to: from, value: '0x0', data: data || dataFor(hash) };
  const [gas, price, bal] = await Promise.all([rpc('eth_estimateGas', [tx]), rpc('eth_gasPrice', []), rpc('eth_getBalance', [from, 'latest'])]);
  const cost = BigInt(gas) * BigInt(price);
  return { eth, tx: { ...tx, gas: '0x' + (BigInt(gas) * 12n / 10n).toString(16) }, cost, enough: BigInt(bal) >= cost * 2n };
}
export async function send(p) { return p.eth.request({ method: 'eth_sendTransaction', params: [p.tx] }); }
export async function waitReceipt(txHash, tries = 60) {
  for (let i = 0; i < tries; i++) { const r = await rpc('eth_getTransactionReceipt', [txHash]); if (r) return r; await new Promise((s) => setTimeout(s, 1500)); }
  throw new Error('Still waiting for the transaction. Check it again in a minute.');
}

// Check a file (by its hash) against a transaction on chain.
export async function verify(hash, txHash) {
  const tx = await rpc('eth_getTransactionByHash', [txHash]);
  if (!tx) return { ok: false, why: 'This transaction was not found on Robinhood Chain.' };
  if (!tx.blockNumber) return { ok: false, why: 'This transaction is not in a block yet.' };
  const rc = await rpc('eth_getTransactionReceipt', [txHash]);
  if (!rc || rc.status !== '0x1') return { ok: false, why: 'This transaction failed on chain.' };
  const input = (tx.input || '').toLowerCase();
  if (!input.startsWith('0x' + TAG) || input.length !== 2 + 8 + 64) return { ok: false, why: 'This transaction is not a Quantaquill notary record.' };
  const onchain = input.slice(10);
  const blk = await rpc('eth_getBlockByNumber', [tx.blockNumber, false]);
  const rec = { by: tx.from.toLowerCase(), block: parseInt(tx.blockNumber, 16), time: parseInt(blk.timestamp, 16) * 1000, onchain };
  return hash === onchain ? { ok: true, ...rec } : { ok: false, ...rec, why: 'The file does not match. Its SHA-256 is different from the hash recorded in this transaction.' };
}
