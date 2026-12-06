// On-chain notary. The file is hashed here (SHA-256) and never leaves the device.
// Only the 32-byte hash goes on Robinhood Chain. Since 0.12 it is a QuillBook Note record (kind "QQN1"), so
// Quantum Lookup can find it by address or by hash. QuillBook only emits events: no funds, no tokens, nothing
// to approve, no fee to us. Records from 0.4 to 0.11 (a zero-value transaction to yourself with
// input = "QQN1" + sha256) still check. Anyone can check with the file and the transaction hash.
import { RPC } from './holder.js';
import * as B from './book.js';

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

// prepare -> simulate -> you sign in your wallet (a QuillBook Note record)
export const prepare = (hash, kind = B.KIND.notary) => B.prepare(B.callNote(kind, hash));
export const send = B.send;
export async function waitReceipt(txHash, tries = 60) {
  for (let i = 0; i < tries; i++) { const r = await rpc('eth_getTransactionReceipt', [txHash]); if (r) return r; await new Promise((s) => setTimeout(s, 1500)); }
  throw new Error('Still waiting for the transaction. Check it again in a minute.');
}

// Check a file (by its hash) against a transaction on chain: a QuillBook record or an older one.
export async function verify(hash, txHash) {
  const r = await B.byTx(txHash);
  const not = 'This transaction is not a Quantaquill notary record.';
  if (!r.ok) return { ok: false, why: r.why === 'This transaction is not a Quantaquill record.' ? not : r.why };
  const n = r.records.find((x) => x.type === 'note' && x.kind === B.KIND.notary);
  if (!n) return { ok: false, why: not };
  const rec = { by: n.by, block: n.block, time: n.time, onchain: n.hash };
  return hash === n.hash ? { ok: true, ...rec } : { ok: false, ...rec, why: 'The file does not match. Its SHA-256 is different from the hash recorded in this transaction.' };
}
