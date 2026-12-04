// Post-quantum tools for wallets on Robinhood Chain.
//
// Check: an address's public key is revealed the first time it signs a transaction. A large enough
// quantum computer running Shor's algorithm could one day recover the private key from that public key.
// Addresses that have never sent a transaction only expose a hash of the key, which Shor does not break.
// We read the account's nonce from the chain. Nothing is signed.
//
// Claim: links a wallet to your Quantaquill ML-DSA-65 key (FIPS 204). The wallet signs a fixed message
// (no transaction), your ML-DSA key signs the message plus that signature, and the SHA-256 of the claim
// goes on chain in a zero-value transaction to yourself: input = "QQC1" (0x51514331) + sha256(claim).
// It proves, from today's block onward, that whoever controls the wallet also held this quantum-safe key.
// It does not make the wallet itself quantum-safe; that needs the chain to support it.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { recover } from './holder.js';
import { rpc } from './notary.js';
import { b64u, unb64u, hex, utf8 } from './crypto.js';

export const TAG = '51514331'; // "QQC1"
export const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s).trim());

export async function exposure(addr) {
  const a = String(addr).trim().toLowerCase();
  if (!isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const [nonce, code] = await Promise.all([rpc('eth_getTransactionCount', [a, 'latest']), rpc('eth_getCode', [a, 'latest'])]);
  const sent = parseInt(nonce, 16);
  if (code && code !== '0x') return { addr: a, kind: 'contract', sent };
  return { addr: a, kind: sent > 0 ? 'exposed' : 'hidden', sent };
}

export const keyId = (pk) => hex(sha3_256(pk));
export function claimMessage(addr, pk, issued) {
  return `Quantaquill post-quantum claim v1\n\nThis links your wallet to your Quantaquill ML-DSA-65 key. It is not a transaction. It costs nothing and moves no funds.\n\nWallet: ${addr}\nML-DSA-65 key: ${keyId(pk)}\nChain: Robinhood Chain (4663)\nIssued: ${issued}`;
}
const bound = (m, sw) => utf8(m + '\n' + sw);
export const encode = (rec) => b64u(utf8(JSON.stringify(rec)));
export const claimHash = (rec) => hex(sha256(utf8(JSON.stringify(rec))));
export const dataFor = (hash) => '0x' + TAG + hash;

// Build a claim with a signer (the wallet) and your identity. No network.
export function buildClaim(addr, me, walletSig, issued) {
  const m = claimMessage(addr, me.sigPk, issued);
  const sq = dsa.sign(bound(m, walletSig), me.sigSk);
  return { v: 1, m, sw: walletSig, pk: b64u(me.sigPk), sq: b64u(sq) };
}

// Wallet steps: the wallet signs the claim message (EIP-191). Then prepare -> simulate -> you sign the record tx.
export async function signWithWallet(me) {
  const eth = globalThis.ethereum;
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [a] = await eth.request({ method: 'eth_requestAccounts' });
  if (!a) throw new Error('No account selected.');
  const addr = a.toLowerCase(), issued = new Date().toISOString();
  const m = claimMessage(addr, me.sigPk, issued);
  const sw = await eth.request({ method: 'personal_sign', params: ['0x' + hex(utf8(m)), addr] });
  if (recover(m, sw) !== addr) throw new Error('The wallet signature did not match this address.');
  return buildClaim(addr, me, sw, issued);
}

export function parseClaim(rec) {
  const wallet = (rec.m.match(/^Wallet: (0x[0-9a-f]{40})$/m) || [])[1];
  const key = (rec.m.match(/^ML-DSA-65 key: ([0-9a-f]{64})$/m) || [])[1];
  const issued = (rec.m.match(/^Issued: (.+)$/m) || [])[1];
  return { wallet, key, issued };
}
// Checks everything that does not need the chain.
export function checkOffline(rec) {
  if (!rec || rec.v !== 1 || typeof rec.m !== 'string') return { ok: false, why: 'This is not a Quantaquill claim.' };
  const { wallet, key, issued } = parseClaim(rec);
  if (!wallet || !key || !rec.m.startsWith('Quantaquill post-quantum claim v1\n')) return { ok: false, why: 'This is not a Quantaquill claim.' };
  let pk, sq;
  try { pk = unb64u(rec.pk); sq = unb64u(rec.sq); } catch { return { ok: false, why: 'The claim is damaged.' }; }
  if (keyId(pk) !== key) return { ok: false, why: 'The ML-DSA key does not match the one named in the claim.' };
  let signer; try { signer = recover(rec.m, rec.sw); } catch { return { ok: false, why: 'The wallet signature is not valid.' }; }
  if (signer !== wallet) return { ok: false, why: 'The wallet signature was not made by the wallet named in the claim.' };
  if (!dsa.verify(sq, bound(rec.m, rec.sw), pk)) return { ok: false, why: 'The ML-DSA-65 signature does not check out.' };
  return { ok: true, wallet, key, issued, id: key.slice(0, 20).toUpperCase().match(/.{4}/g).join('-') };
}
// Full check: the claim, plus the on-chain record that fixes it in time.
export async function verify(code, txHash) {
  let rec; try { rec = JSON.parse(new TextDecoder().decode(unb64u(code))); } catch { return { ok: false, why: 'This is not a valid claim link.' }; }
  const off = checkOffline(rec); if (!off.ok) return off;
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash || '')) return { ...off, ok: false, why: 'The claim has no transaction to check.' };
  const tx = await rpc('eth_getTransactionByHash', [txHash]);
  if (!tx || !tx.blockNumber) return { ...off, ok: false, why: 'The record transaction was not found on Robinhood Chain.' };
  const rc = await rpc('eth_getTransactionReceipt', [txHash]);
  if (!rc || rc.status !== '0x1') return { ...off, ok: false, why: 'The record transaction failed on chain.' };
  if (tx.from.toLowerCase() !== off.wallet) return { ...off, ok: false, why: 'The record was sent by a different wallet than the one in the claim.' };
  if ((tx.input || '').toLowerCase() !== dataFor(claimHash(rec))) return { ...off, ok: false, why: 'The transaction does not record this claim.' };
  const blk = await rpc('eth_getBlockByNumber', [tx.blockNumber, false]);
  return { ...off, ok: true, block: parseInt(tx.blockNumber, 16), time: parseInt(blk.timestamp, 16) * 1000, tx: txHash };
}
