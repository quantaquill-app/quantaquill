// Quantum Vouch (0.19): one address signs a short public statement about another, and can withdraw it later.
//
// A vouch is one QuillBook record, 0 ETH, sent to the address it is about:
//   send(subject, "QQV1" || 0x01 || text length (u16, big-endian) || text (UTF-8, 1 to 280 bytes) || ML-DSA-65 signature)
// The signature covers the chain, both addresses and the text, and is checked against the voucher's key history
// (0.15): a key that was current, or earlier and not yet revoked, at that block counts.
// A withdrawal goes to the same address:
//   send(subject, "QQV1" || 0x00 || vouch transaction (32 bytes) [|| ML-DSA-65 signature])
// Withdrawing only takes trust away, so it counts when it comes from the address that wrote the vouch, signed by
// its key or by the wallet alone (labelled that way). Vouches are public plain text, never sealed.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import * as B from './book.js';

const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQV1'), SIG = 3309;
export const MAX_TEXT = 280;
export const PRESETS = ['I know who controls this address.', 'I have worked with them.', 'They kept their word with me.', 'This is their real address.'];
const clean = (s) => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').trim();
export function normText(s) {
  const t = clean(s), n = te.encode(t).length;
  if (!t) throw new Error('Write the statement first.');
  if (n > MAX_TEXT) throw new Error(`A vouch is up to ${MAX_TEXT} bytes. This one is ${n}.`);
  return t;
}
const vmsg = (from, to, text) => cat(te.encode(`quantaquill.vouch/v1\nchain:${B.CHAIN.id}\nfrom:${from.toLowerCase()}\nto:${to.toLowerCase()}\n`), te.encode(text));
const wmsg = (from, to, tx) => cat(te.encode(`quantaquill.vouch-withdraw/v1\nchain:${B.CHAIN.id}\nfrom:${from.toLowerCase()}\nto:${to.toLowerCase()}\n`), unhx(tx));

export function vouchPayload(me, from, to, text) {
  const t = normText(text), b = te.encode(t);
  return cat(TAG, Uint8Array.of(1, b.length >> 8, b.length & 255), b, dsa.sign(vmsg(from, to, t), me.sigSk));
}
export function withdrawPayload(me, from, to, tx) {
  const h = String(tx).toLowerCase(); if (!/^0x[0-9a-f]{64}$/.test(h)) throw new Error('A vouch transaction is 0x and 64 characters.');
  const base = cat(TAG, Uint8Array.of(0), unhx(h));
  return me ? cat(base, dsa.sign(wmsg(from, to, h), me.sigSk)) : base;
}
export function readVouch(box) {
  if (box.length < 6 || !TAG.every((x, i) => box[i] === x)) return null;
  if (box[4] === 1) {
    const n = (box[5] << 8) | box[6];
    if (n < 1 || n > MAX_TEXT || box.length !== 7 + n + SIG) return null;
    let text; try { text = td.decode(box.subarray(7, 7 + n)); } catch { return null; }
    if (clean(text) !== text) return null;
    return { kind: 'vouch', text, sig: box.slice(7 + n) };
  }
  if (box[4] === 0 && (box.length === 37 || box.length === 37 + SIG)) return { kind: 'withdraw', tx: '0x' + hx(box.subarray(5, 37)), sig: box.length > 37 ? box.slice(37) : null };
  return null;
}
const vfy = (sig, m, pk) => { try { return dsa.verify(sig, m, pk); } catch { return false; } };
const counts = (s) => s === 'current' || s === 'earlier';

// Checks a set of QuillBook message logs: vouches with their key status, and the withdrawals that apply to them.
async function check(ls, f) {
  const t = await B.times(ls, f), hist = {}, vs = [], ws = [];
  const histOf = async (a) => { if (!(a in hist)) hist[a] = await B.historyOf(a, f).catch(() => null); return hist[a]; };
  const keyFor = (hs, sig, m) => (hs && sig ? hs.keys.slice().reverse().find((x) => vfy(sig, m, x.sigPk)) : null);
  for (const l of ls) {
    const r = readVouch(B.logBytes(l.data)); if (!r) continue;
    const by = B.addrOf(l.topics[2]), to = B.addrOf(l.topics[1]), at = B.base(l, t);
    if (r.kind === 'vouch') {
      const hs = await histOf(by), k = keyFor(hs, r.sig, vmsg(by, to, r.text)), status = k ? B.signerStatus(hs, k.sigPk, at.block) : null;
      vs.push({ ...at, by, to, text: r.text, keyId: k?.id || null, status, valid: by !== to && counts(status), withdrawn: null });
    } else ws.push({ ...at, by, to, ref: r.tx, sig: r.sig });
  }
  for (const w of ws) {
    const v = vs.find((x) => x.tx === w.ref && x.by === w.by && x.to === w.to);
    if (!v || v.withdrawn || w.block < v.block) continue;
    const hs = await histOf(w.by), k = keyFor(hs, w.sig, wmsg(w.by, w.to, w.ref));
    v.withdrawn = { tx: w.tx, time: w.time, block: w.block, signed: !!k };
  }
  for (const v of vs) v.active = v.valid && !v.withdrawn;
  return vs;
}

// Vouches about an address, oldest first. `active` counts those that check out and were not withdrawn.
export async function vouchesFor(addr, f = fetch) {
  if (!B.isAddr(addr)) throw new Error('That is not a 0x address.');
  const a = addr.toLowerCase(), rows = await check(await B.logs([B.TOPIC.message, B.topicAddr(a)], f), f);
  return { addr: a, rows, active: rows.filter((r) => r.active).length };
}
// Vouches an address wrote about others, oldest first.
export async function vouchesBy(addr, f = fetch) {
  if (!B.isAddr(addr)) throw new Error('That is not a 0x address.');
  const a = addr.toLowerCase(), rows = await check(await B.logs([B.TOPIC.message, null, B.topicAddr(a)], f), f);
  return { addr: a, rows, active: rows.filter((r) => r.active).length };
}

// Vouch for an address: prepared and simulated, then you sign in your wallet. Needs the key this address has
// published, so anyone can check the statement against it.
export async function prepareVouch(me, to, text, opts = {}) {
  if (!B.isAddr(to)) throw new Error('Paste the 0x address you are vouching for.');
  const subject = to.trim().toLowerCase(), t = normText(text), from = opts.from || (await B.account(opts.eth));
  if (subject === from) throw new Error('You can’t vouch for your own address.');
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Vouch from the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Messages page first, so others can check your vouch.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  const mine = (await vouchesFor(subject, opts.f)).rows.find((r) => r.by === from && r.active);
  if (mine) throw new Error('You already vouch for this address. Withdraw that vouch first to write a new one.');
  return { ...(await B.prepare(B.callSend(subject, vouchPayload(me, from, subject, t)), { ...opts, from })), owner: from, to: subject, text: t };
}
// Withdraw one of your vouches. Signed with your key when this device has it, or by the wallet alone.
export async function prepareWithdraw(me, row, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  if (!row || row.by !== from) throw new Error(row ? `This vouch was written by ${B.short(row.by)}. Switch your wallet to that address to withdraw it.` : 'Choose a vouch first.');
  if (row.withdrawn) throw new Error('This vouch is already withdrawn.');
  return { ...(await B.prepare(B.callSend(row.to, withdrawPayload(me, from, row.to, row.tx)), { ...opts, from })), owner: from, to: row.to, ref: row.tx, signed: !!me };
}
