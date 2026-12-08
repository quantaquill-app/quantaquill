// ZK holder pass. Prove you hold at least 1,000,000 QUILL without revealing which wallet is yours.
//
// Register once: your wallet signs a fixed message; the pass secret is derived from that signature and
// never leaves the browser. Its public pass key is the low 160 bits of Poseidon(secret). You publish it by
// sending 0 QUILL to that 160-bit value used as an address (a normal token transfer, nothing moves).
//
// The holder group is rebuilt by anyone from QUILL's own Transfer events at a block B: every registered
// wallet that held at least M QUILL at B, one key per wallet (its latest), in order of first registration,
// as leaves of a Poseidon Merkle tree of depth 16. A Groth16 proof shows your key is one of the leaves
// and outputs nullifier = Poseidon(secret, scope), which is the same each time for the same scope.
import { poseidon1 } from 'poseidon-lite/poseidon1';
import { poseidon2 } from 'poseidon-lite/poseidon2';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { QUILL, MIN } from './holder.js';
import { rpc, CHAIN } from './notary.js';

export const P = 21888242871839275222246405745257275088548364400416711303968931735017796203329n;
export const MINT_BLOCK = 129718603; // QUILL's first Transfer (the mint)
export const DEPTH = 16;
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const word = (x) => x.toString(16).padStart(64, '0');
export const field = (text) => BigInt('0x' + hx(keccak_256(te.encode(text)))) % P;
export const keyOf = (secret) => poseidon1([secret]) & ((1n << 160n) - 1n);
export const keyAddr = (key) => '0x' + key.toString(16).padStart(40, '0');

export const MESSAGE = 'Quantaquill holder pass v1\n\nThis signature creates your private pass key on this device. It is not a transaction, costs nothing and moves no funds. Only sign it on quantaquill.com.';
export function secretFrom(sigHex) {
  const s = Uint8Array.from(sigHex.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
  return BigInt('0x' + hx(sha256(new Uint8Array([...te.encode('quantaquill.pass/v1'), ...keccak_256(s)])))) % P;
}

// ---- the group, from chain data ----
export async function transfers(toBlock) {
  const out = [];
  for (let from = MINT_BLOCK; from <= toBlock; from += 9_000_000) {
    const to = Math.min(toBlock, from + 9_000_000 - 1);
    out.push(...await rpc('eth_getLogs', [{ address: QUILL, topics: [TRANSFER], fromBlock: '0x' + from.toString(16), toBlock: '0x' + to.toString(16) }]));
  }
  return out;
}
export function groupFrom(logs, min) {
  const bal = new Map(), reg = new Map();
  const sorted = logs.slice().sort((a, b) => parseInt(a.blockNumber, 16) - parseInt(b.blockNumber, 16) || parseInt(a.logIndex, 16) - parseInt(b.logIndex, 16));
  sorted.forEach((l, i) => {
    const f = '0x' + l.topics[1].slice(26), t = '0x' + l.topics[2].slice(26), v = BigInt(l.data === '0x' ? 0 : l.data);
    bal.set(f, (bal.get(f) || 0n) - v); bal.set(t, (bal.get(t) || 0n) + v);
    if (v === 0n && f !== '0x0000000000000000000000000000000000000000') {
      const r = reg.get(f); reg.set(f, { first: r ? r.first : i, key: BigInt(t) });
    }
  });
  const members = [...reg.entries()].filter(([w]) => (bal.get(w) || 0n) >= min).sort((a, b) => a[1].first - b[1].first);
  return { wallets: members.map(([w]) => w), leaves: members.map(([, r]) => r.key), registered: reg };
}
const ZEROS = [0n]; for (let i = 0; i < DEPTH; i++) ZEROS.push(poseidon2([ZEROS[i], ZEROS[i]]));
export function tree(leaves) {
  if (leaves.length > 2 ** DEPTH) throw new Error('Group too large.');
  const levels = [leaves.slice()];
  for (let d = 0; d < DEPTH; d++) {
    const cur = levels[d], next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(poseidon2([cur[i], i + 1 < cur.length ? cur[i + 1] : ZEROS[d]]));
    levels.push(next.length ? next : [ZEROS[d + 1]]);
  }
  const root = leaves.length ? levels[DEPTH][0] : ZEROS[DEPTH];
  const path = (index) => { const p = [], idx = []; let i = index; for (let d = 0; d < DEPTH; d++) { const s = i ^ 1; p.push(s < levels[d].length ? levels[d][s] : ZEROS[d]); idx.push(i & 1); i >>= 1; } return { path: p, idx }; };
  return { root, path };
}
let logSource = transfers;
export function useLogs(fn) { logSource = fn; } // tests
export async function group(block, min = MIN) { return groupFrom(await logSource(block), min); }

// ---- wallet steps: prepare -> simulate -> you sign ----
async function wallet() {
  const eth = globalThis.ethereum;
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [addr] = await eth.request({ method: 'eth_requestAccounts' });
  return { eth, addr: addr.toLowerCase() };
}
export async function deriveSecret() {
  const { eth, addr } = await wallet();
  const sig = await eth.request({ method: 'personal_sign', params: ['0x' + hx(te.encode(MESSAGE)), addr] });
  return { addr, secret: secretFrom(sig) };
}
export async function prepareRegister(addr, secret) {
  const { eth } = await wallet();
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) !== CHAIN.id) {
    try { await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: CHAIN.hex }] }); } catch { throw new Error('Switch your wallet to Robinhood Chain and try again.'); }
  }
  const to = keyOf(secret);
  const tx = { from: addr, to: QUILL, value: '0x0', data: '0xa9059cbb' + word(to) + word(0n) };
  const ok = await rpc('eth_call', [tx, 'latest']);
  if (BigInt(ok || '0x0') !== 1n) throw new Error('The simulation failed. Nothing was sent.');
  const gas = await rpc('eth_estimateGas', [tx]);
  return { eth, key: to, tx: { ...tx, gas: '0x' + (BigInt(gas) * 13n / 10n).toString(16) } };
}
export const sendRegister = (p) => p.eth.request({ method: 'eth_sendTransaction', params: [p.tx] });

// ---- proofs ----
let snark = null;
export function useSnark(s) { snark = s; }
async function getSnark(base) {
  if (snark) return snark;
  if (globalThis.snarkjs) return (snark = globalThis.snarkjs);
  await new Promise((res, rej) => { const s = document.createElement('script'); s.src = base + 'snarkjs.min.js'; s.onload = res; s.onerror = () => rej(new Error('Could not load the proof library.')); document.head.append(s); });
  return (snark = globalThis.snarkjs);
}
const b64u = (s) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));

export async function makePass({ secret, addr, scope, message, base, wasm, zkey }) {
  const block = parseInt(await rpc('eth_blockNumber', []), 16) - 2;
  const g = await group(block);
  const i = g.wallets.indexOf(addr);
  if (i < 0) {
    const r = g.registered.get(addr);
    throw new Error(!r ? 'This wallet has not registered a pass key yet. Do step 1 first.' : 'This wallet holds less than 1,000,000 QUILL right now.');
  }
  if (g.leaves[i] !== keyOf(secret)) throw new Error('This wallet registered a different pass key. Register again with this signature.');
  const t = tree(g.leaves), { path, idx } = t.path(i);
  const S = await getSnark(base);
  const input = { secret: secret.toString(), path: path.map(String), idx: idx.map(String), scope: field(scope).toString(), message: field(message).toString() };
  const { proof, publicSignals } = await S.groth16.fullProve(input, wasm || base + 'quillpass.wasm', zkey || base + 'quillpass.zkey');
  if (BigInt(publicSignals[0]) !== t.root) throw new Error('Proof root mismatch.');
  const pass = { v: 1, b: block, m: (MIN / 10n ** 18n).toString(), s: scope, t: message, r: publicSignals[0], n: publicSignals[1], p: { a: proof.pi_a.slice(0, 2), b: proof.pi_b.slice(0, 2), c: proof.pi_c.slice(0, 2) } };
  return { pass, code: b64u(JSON.stringify(pass)), size: g.leaves.length };
}
export const encode = (pass) => b64u(JSON.stringify(pass));
export function decode(code) { return JSON.parse(unb64u(code.trim().replace(/^.*#pass=/, ''))); }
export async function verifyPass(code, { base, vkey }) {
  let pass; try { pass = decode(code); } catch { return { ok: false, why: 'This is not a valid pass.' }; }
  if (pass.v !== 1) return { ok: false, why: 'Unknown pass version.' };
  const min = BigInt(pass.m) * 10n ** 18n;
  const g = await group(pass.b, min);
  const root = tree(g.leaves).root;
  const base_ = { block: pass.b, min: pass.m, scope: pass.s, message: pass.t, nullifier: pass.n, size: g.leaves.length };
  if (root.toString() !== pass.r) return { ok: false, ...base_, why: 'The pass was made for a different holder group than the chain shows at that block.' };
  const S = await getSnark(base);
  const vk = vkey || await (await fetch(base + 'quillpass.vkey.json')).json();
  const proof = { pi_a: [...pass.p.a, '1'], pi_b: [...pass.p.b, ['1', '0']], pi_c: [...pass.p.c, '1'], protocol: 'groth16', curve: 'bn128' };
  const ok = await S.groth16.verify(vk, [pass.r, pass.n, field(pass.s).toString(), field(pass.t).toString()], proof);
  return ok ? { ok: true, ...base_ } : { ok: false, ...base_, why: 'The zero-knowledge proof does not check out.' };
}
