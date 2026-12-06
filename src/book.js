// QuillBook: the public record behind Quantum Lookup (0.12) and Quantum Messages (0.13).
//
// A tiny contract on Robinhood Chain that only emits events. It holds no funds and has no owner, no admin,
// no storage and no tokens. Source: contracts/QuillBook.sol. It sits at the same address for anyone who
// deploys it, because it goes through the standard CREATE2 deployer with a fixed salt.
//   Key(owner, card)        a Quantaquill key card + an ML-DSA-65 proof that the sender holds it
//   Note(by, kind, hash)    "QQN1" = SHA-256 of a file (notary), "QQC1" = SHA-256 of a claim
//   Message(to, from, box)  an envelope sealed in the browser to the recipient's key. Only ciphertext.
// Everything is read with eth_getLogs on the public RPC. Every write is prepared, simulated, then you sign.
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { fingerprint, hashId } from './crypto.js';

export const RPC = 'https://rpc.mainnet.chain.robinhood.com';
export const CHAIN = { id: 4663, hex: '0x1237', name: 'Robinhood Chain', explorer: 'https://robinhoodchain.blockscout.com' };
export const BOOK = '0x9493e1b2c605d91bc9c5c58ccbd4c60f78db6c89';
export const DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c'; // standard CREATE2 deployer
export const SALT = '0x6ca22bc7e6d66602fe415b8a63d192ae08bbed4e5f72bea92eebf9bb6c511363'; // keccak256("quantaquill.quillbook.v1")
export const START = 131_500_000; // no QuillBook record can be older than this block
const SPAN = 9_900_000; // the public RPC allows 10,000,000 blocks per eth_getLogs call

export const KIND = { notary: '51514e31', claim: '51514331' }; // "QQN1", "QQC1"
const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => { s = s.replace(/^0x/, ''); const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16); return o; };
const sig = (s) => hx(keccak_256(te.encode(s)));
export const TOPIC = { key: '0x' + sig('Key(address,bytes)'), note: '0x' + sig('Note(address,bytes4,bytes32)'), message: '0x' + sig('Message(address,address,bytes)') };
const SEL = { key: sig('publishKey(bytes)').slice(0, 8), note: sig('note(bytes4,bytes32)').slice(0, 8), send: sig('send(address,bytes)').slice(0, 8) };
export const MAX_BOX = 16384;

export const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s).trim());
export const isHash = (s) => /^(0x)?[0-9a-fA-F]{64}$/.test(String(s).trim());
export const short = (a) => a.slice(0, 6) + '…' + a.slice(-4);
export const txLink = (h) => `${CHAIN.explorer}/tx/${h}`;
const word = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const topicAddr = (a) => '0x' + word(a);

// ---------- calldata (pure) ----------
function bytesTail(b) { const h = hx(b); return word(b.length.toString(16)) + h.padEnd(Math.ceil(h.length / 64) * 64, '0'); }
export const callKey = (payload) => '0x' + SEL.key + word('20') + bytesTail(payload);
export function callNote(kind, hash) {
  if (!/^[0-9a-f]{8}$/.test(kind)) throw new Error('Unknown record kind.');
  const h = hash.replace(/^0x/, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h) || /^0+$/.test(h)) throw new Error('A record needs a 32-byte hash.');
  return '0x' + SEL.note + kind.padEnd(64, '0') + h;
}
export function callSend(to, box) {
  if (!isAddr(to)) throw new Error('Enter a full 0x address.');
  if (!box.length || box.length > MAX_BOX) throw new Error('The sealed message is too large. Make it shorter.');
  return '0x' + SEL.send + word(to) + word('40') + bytesTail(box);
}
// ABI "bytes" at offset 0 of a log's data
export function logBytes(data) {
  const d = data.replace(/^0x/, ''), off = parseInt(d.slice(0, 64), 16) * 2, len = parseInt(d.slice(off, off + 64), 16);
  return unhx(d.slice(off + 64, off + 64 + len * 2));
}

// ---------- key records (pure) ----------
// payload = key card (3200 bytes: X-Wing 1216 + ML-DSA-65 1952 + SLH-DSA 32) || ML-DSA-65 proof (3309 bytes).
// The proof signs the owner address and the chain, so a card can't be replayed under someone else's address.
const CARD = 3200, PROOF = 3309;
const keyMsg = (owner, card) => { const h = sha3_256(card); const m = te.encode(`quantaquill.key/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`); const o = new Uint8Array(m.length + 32); o.set(m); o.set(h, m.length); return o; };
export function keyPayload(me, owner) {
  if (!me?.card || me.card.length !== CARD) throw new Error('This key is from before 0.7. Make a new key to publish it.');
  const p = new Uint8Array(CARD + PROOF); p.set(me.card); p.set(dsa.sign(keyMsg(owner, me.card), me.sigSk), CARD); return p;
}
export function readKey(owner, payload) {
  if (payload.length !== CARD + PROOF) return null;
  const card = payload.subarray(0, CARD), sigPk = card.subarray(1216, 3168);
  let ok = false; try { ok = dsa.verify(payload.subarray(CARD), keyMsg(owner, card), sigPk); } catch { ok = false; }
  if (!ok) return null;
  return { card: card.slice(), kemPk: card.slice(0, 1216), sigPk: sigPk.slice(), hashPk: card.slice(3168), id: fingerprint(card.subarray(0, 3168)), hashId: hashId(card.subarray(3168)) };
}

// ---------- network ----------
export async function rpc(method, params, f = fetch) {
  for (let i = 0; ; i++) {
    const r = await f(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    if (r.status === 429 && i < 4) { await new Promise((s) => setTimeout(s, 800 * 2 ** i)); continue; }
    if (!r.ok) throw new Error('The public RPC answered ' + r.status + '. Try again in a minute.');
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || 'RPC error');
    return j.result;
  }
}
export const deployed = async (f = fetch) => (await rpc('eth_getCode', [BOOK, 'latest'], f)) !== '0x';

// All logs for a topic filter, newest last, in 9.9M-block windows from START.
export async function logs(topics, f = fetch) {
  const head = parseInt(await rpc('eth_blockNumber', [], f), 16), out = [];
  for (let a = START; a <= head; a += SPAN) {
    // the last window ends at 'latest': the RPC's nodes can be a block apart, and a number past their head is refused
    const b = a + SPAN - 1 >= head ? 'latest' : '0x' + (a + SPAN - 1).toString(16);
    out.push(...(await rpc('eth_getLogs', [{ address: BOOK, fromBlock: '0x' + a.toString(16), toBlock: b, topics }], f)));
  }
  return out.filter((l) => !l.removed).sort((x, y) => parseInt(x.blockNumber, 16) - parseInt(y.blockNumber, 16) || parseInt(x.logIndex, 16) - parseInt(y.logIndex, 16));
}
async function times(list, f) {
  const blocks = [...new Set(list.map((l) => l.blockNumber))], t = {};
  for (const b of blocks) { const k = await rpc('eth_getBlockByNumber', [b, false], f); t[b] = parseInt(k.timestamp, 16) * 1000; }
  return t;
}
const base = (l, t) => ({ block: parseInt(l.blockNumber, 16), time: t[l.blockNumber], tx: l.transactionHash });
const addrOf = (topic) => '0x' + topic.slice(-40);
export const kindName = (k) => (k === KIND.notary ? 'notary' : k === KIND.claim ? 'claim' : 'other');
const parseNote = (l, t) => ({ ...base(l, t), type: 'note', by: addrOf(l.topics[1]), kind: l.topics[2].slice(2, 10), name: kindName(l.topics[2].slice(2, 10)), hash: l.topics[3].slice(2) });

// The current key of an address: the newest Key record whose proof checks out.
export async function keyOf(addr, f = fetch) {
  const a = addr.trim().toLowerCase(), ls = await logs([TOPIC.key, topicAddr(a)], f);
  for (let i = ls.length - 1; i >= 0; i--) {
    const k = readKey(a, logBytes(ls[i].data));
    if (k) { const t = await times([ls[i]], f); return { ...k, ...base(ls[i], t), owner: a, count: ls.length }; }
  }
  return null;
}

// ---------- Quantum Lookup ----------
// An address: its published key, its notary and claim records, and how many messages it sent and received.
export async function byAddress(addr, f = fetch) {
  const a = addr.trim().toLowerCase();
  if (!isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const [notes, inbox, sent, key] = await Promise.all([
    logs([TOPIC.note, topicAddr(a)], f), logs([TOPIC.message, topicAddr(a)], f), logs([TOPIC.message, null, topicAddr(a)], f), keyOf(a, f),
  ]);
  const t = await times(notes, f);
  return { addr: a, key, notes: notes.map((l) => parseNote(l, t)).reverse(), received: inbox.length, sent: sent.length };
}
// A hash: every notary or claim record of it, by anyone.
export async function byHash(hash, f = fetch) {
  const h = hash.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error('A hash is 64 characters, 0-9 and a-f.');
  const ls = await logs([TOPIC.note, null, null, '0x' + h], f), t = await times(ls, f);
  return ls.map((l) => parseNote(l, t));
}
// A transaction: a QuillBook record, or an older Quantaquill record sent to yourself (0.4 to 0.11).
export async function byTx(hash, f = fetch) {
  const tx = await rpc('eth_getTransactionByHash', [hash], f);
  if (!tx) return { ok: false, why: 'This transaction was not found on Robinhood Chain.' };
  if (!tx.blockNumber) return { ok: false, why: 'This transaction is not in a block yet.' };
  const rc = await rpc('eth_getTransactionReceipt', [hash], f);
  if (!rc || rc.status !== '0x1') return { ok: false, why: 'This transaction failed on chain.' };
  const blk = await rpc('eth_getBlockByNumber', [tx.blockNumber, false], f), time = parseInt(blk.timestamp, 16) * 1000;
  const from = tx.from.toLowerCase(), block = parseInt(tx.blockNumber, 16), records = [];
  for (const l of rc.logs || []) {
    if (l.address.toLowerCase() !== BOOK) continue;
    const t = { [l.blockNumber]: time };
    if (l.topics[0] === TOPIC.note) records.push(parseNote(l, t));
    else if (l.topics[0] === TOPIC.key) { const k = readKey(addrOf(l.topics[1]), logBytes(l.data)); records.push({ ...base(l, t), type: 'key', owner: addrOf(l.topics[1]), valid: !!k, id: k?.id }); }
    else if (l.topics[0] === TOPIC.message) records.push({ ...base(l, t), type: 'message', to: addrOf(l.topics[1]), from: addrOf(l.topics[2]), size: logBytes(l.data).length });
  }
  const input = (tx.input || '').toLowerCase();
  if (!records.length && tx.to && tx.to.toLowerCase() === from && input.length === 2 + 8 + 64 && (input.startsWith('0x' + KIND.notary) || input.startsWith('0x' + KIND.claim))) {
    const kind = input.slice(2, 10);
    records.push({ type: 'note', by: from, kind, name: kindName(kind), hash: input.slice(10), block, time, tx: hash, legacy: true });
  }
  if (!records.length) return { ok: false, why: 'This transaction is not a Quantaquill record.' };
  return { ok: true, from, block, time, tx: hash, records };
}
// One search box: an address, a 64-character hash, or a transaction hash. A 0x-prefixed 64-character value can be
// either a file hash or a transaction, so both are tried.
export async function lookup(q, f = fetch) {
  const s = String(q).trim();
  if (isAddr(s)) return { type: 'address', ...(await byAddress(s, f)) };
  if (!isHash(s)) throw new Error('Paste a 0x address, a file hash (64 characters) or a transaction hash.');
  const h = s.toLowerCase().replace(/^0x/, '');
  const [notes, tx] = await Promise.all([byHash(h, f), s.startsWith('0x') ? byTx('0x' + h, f).catch(() => null) : null]);
  if (tx && tx.ok) return { type: 'tx', ...tx, notes };
  return { type: 'hash', hash: h, notes };
}

// ---------- writes: prepare -> simulate -> you sign ----------
export async function ensureChain(eth) {
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) === CHAIN.id) return;
  try { await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: CHAIN.hex }] }); }
  catch (e) {
    if (e && (e.code === 4902 || /unrecognized|not added|unknown chain/i.test(e.message || ''))) {
      await eth.request({ method: 'wallet_addEthereumChain', params: [{ chainId: CHAIN.hex, chainName: CHAIN.name, rpcUrls: [RPC], nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, blockExplorerUrls: [CHAIN.explorer] }] });
    } else throw new Error('Switch your wallet to Robinhood Chain and try again.');
  }
  if (parseInt(await eth.request({ method: 'eth_chainId' }), 16) !== CHAIN.id) throw new Error('Switch your wallet to Robinhood Chain and try again.');
}
export async function account(eth = globalThis.ethereum) {
  if (!eth) throw new Error('No browser wallet found. Open this page in a browser with a wallet extension.');
  const [a] = await eth.request({ method: 'eth_requestAccounts' });
  if (!a) throw new Error('No account selected.');
  return a.toLowerCase();
}
// data: calldata from callKey / callNote / callSend. from: the account that will sign.
export async function prepare(data, { eth = globalThis.ethereum, f = fetch, from } = {}) {
  from = from || (await account(eth));
  await ensureChain(eth);
  if (!(await deployed(f))) throw new Error('QuillBook is not on Robinhood Chain yet. It has to be deployed once before records can be written.');
  const tx = { from, to: BOOK, value: '0x0', data };
  let gas;
  try { await rpc('eth_call', [tx, 'latest'], f); gas = await rpc('eth_estimateGas', [tx], f); }
  catch (e) { throw new Error('The simulation failed, so nothing was sent: ' + (e.message || 'unknown error')); }
  const [price, bal] = await Promise.all([rpc('eth_gasPrice', [], f), rpc('eth_getBalance', [from, 'latest'], f)]);
  const g = (BigInt(gas) * 12n) / 10n, gp = (BigInt(price) * 11n) / 10n + 1n, cost = g * gp;
  return { eth, from, tx: { ...tx, gas: '0x' + g.toString(16), gasPrice: '0x' + gp.toString(16) }, cost, enough: BigInt(bal) >= cost };
}
export async function send(p) {
  if (parseInt(await p.eth.request({ method: 'eth_chainId' }), 16) !== CHAIN.id) throw new Error('Your wallet left Robinhood Chain. Prepare again.');
  const [a] = await p.eth.request({ method: 'eth_accounts' });
  if (!a || a.toLowerCase() !== p.from) throw new Error('Your wallet switched accounts. Prepare again.');
  return p.eth.request({ method: 'eth_sendTransaction', params: [p.tx] });
}
export async function wait(hash, { f = fetch, tries = 80, every = 1500 } = {}) {
  for (let i = 0; i < tries; i++) { const r = await rpc('eth_getTransactionReceipt', [hash], f).catch(() => null); if (r) return r; await new Promise((s) => setTimeout(s, every)); }
  throw new Error('Still waiting for the transaction. Check it again in a minute.');
}
// The one-time deployment, through the standard CREATE2 deployer. Anyone can send it; the address is the same.
export function deployTx(initcode) { return { to: DEPLOYER, data: SALT + initcode.replace(/^0x/, ''), value: '0x0' }; }
