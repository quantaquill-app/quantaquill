// QUILL holder check. The wallet signs a plain message (no transaction, no approval, nothing moves),
// the signature is checked here, and the balance is read straight from Robinhood Chain.
// The address and balance are stored inside your encrypted data on this device, nowhere else.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const QUILL = '0x311b566423288605b008b82f6c307bb3e57d7537';
export const RPC = 'https://rpc.mainnet.chain.robinhood.com';
export const MIN = 1_000_000n * 10n ** 18n; // 1,000,000 QUILL (18 decimals)
export const FREE = { rooms: 5, capsules: 5 };

const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));

export const isHolder = (h) => !!h && BigInt(h.bal || '0') >= MIN;
export const fmt = (wei) => { const n = BigInt(wei || '0'); const whole = n / 10n ** 18n; const frac = (n % 10n ** 18n) / 10n ** 16n; return whole.toLocaleString('en-US') + '.' + String(frac).padStart(2, '0'); };
export const short = (a) => a.slice(0, 6) + '…' + a.slice(-4);

export function message(addr, issued) {
  return `Quantaquill holder check\n\nThis signature only proves you own this address. It is not a transaction. It costs nothing and moves no funds.\n\nAddress: ${addr}\nToken: QUILL on Robinhood Chain\nIssued: ${issued}`;
}
// EIP-191 personal_sign recovery: keccak256("\x19Ethereum Signed Message:\n" + len + msg)
export function recover(msg, sigHex) {
  const m = te.encode(msg);
  const h = keccak_256(new Uint8Array([...te.encode(`\x19Ethereum Signed Message:\n${m.length}`), ...m]));
  const s = unhx(sigHex);
  if (s.length !== 65) throw new Error('Unexpected signature length.');
  let v = s[64]; if (v >= 27) v -= 27;
  const pub = secp256k1.recoverPublicKey(new Uint8Array([v, ...s.subarray(0, 64)]), h, { prehash: false });
  const full = secp256k1.Point.fromBytes(pub).toBytes(false);
  return '0x' + hx(keccak_256(full.subarray(1)).subarray(12));
}
export async function balance(addr) {
  const data = '0x70a08231' + addr.replace(/^0x/, '').toLowerCase().padStart(64, '0');
  const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: QUILL, data }, 'latest'] }) });
  const j = await r.json();
  if (!j.result) throw new Error('Could not read the balance from Robinhood Chain.');
  return BigInt(j.result).toString();
}
export async function link() {
  const eth = globalThis.ethereum;
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [addr] = await eth.request({ method: 'eth_requestAccounts' });
  if (!addr) throw new Error('No account selected.');
  const msg = message(addr, new Date().toISOString());
  const sig = await eth.request({ method: 'personal_sign', params: ['0x' + hx(te.encode(msg)), addr] });
  if (recover(msg, sig) !== addr.toLowerCase()) throw new Error('The signature does not match this address.');
  return { addr: addr.toLowerCase(), bal: await balance(addr), at: Date.now() };
}
