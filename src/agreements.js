// Quantum Agreements (0.18): one file, a named list of signers, and a status anyone can check.
//
// The creator sends one QuillBook record, 0 ETH, to the file address of 0.16:
//   send(fileAddress, "QQA1" || SHA-256(file) || n (1 byte) || n signer addresses (20 bytes each) || ML-DSA-65 signature)
// The signature covers the chain, the creator's address, the file hash and the exact signer list, and is checked
// against the creator's key history (0.15). Signers then co-sign the file as in 0.16 (QQS1). An agreement is
// complete when every listed address has a co-sign that counts; co-signs from addresses not on the list are shown
// apart. Only the file's hash and the addresses go on chain; the file never leaves the device.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import * as B from './book.js';
import * as CS from './cosign.js';

const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQA1'), SIG = 3309;
export const MAX_SIGNERS = 32;
const norm = (h) => { const x = String(h).trim().toLowerCase().replace(/^0x/, ''); if (!/^[0-9a-f]{64}$/.test(x)) throw new Error('A file hash is 64 characters, 0-9 and a-f.'); return x; };

// A signer list from text: addresses split by spaces, commas or new lines, lower-cased, duplicates dropped.
export function parseSigners(input) {
  const parts = (Array.isArray(input) ? input : String(input).split(/[\s,;]+/)).map((s) => String(s).trim()).filter(Boolean);
  const bad = parts.find((s) => !B.isAddr(s));
  if (bad) throw new Error(`"${bad.length > 20 ? bad.slice(0, 20) + '…' : bad}" is not a 0x address.`);
  const list = [...new Set(parts.map((s) => s.toLowerCase()))];
  if (!list.length) throw new Error('Add at least one signer address.');
  if (list.length > MAX_SIGNERS) throw new Error(`An agreement can name up to ${MAX_SIGNERS} signers.`);
  return list;
}
const body = (h, list) => cat(unhx(h), Uint8Array.of(list.length), ...list.map(unhx));
const msg = (creator, h, list) => cat(te.encode(`quantaquill.agreement/v1\nchain:${B.CHAIN.id}\ncreator:${creator.toLowerCase()}\n`), body(h, list));

export function agreementPayload(me, creator, hash, signers) {
  const h = norm(hash), list = parseSigners(signers);
  return cat(TAG, body(h, list), dsa.sign(msg(creator, h, list), me.sigSk));
}
export function readAgreement(box) {
  if (box.length < 4 + 33 + SIG || !TAG.every((x, i) => box[i] === x)) return null;
  const n = box[36];
  if (n < 1 || n > MAX_SIGNERS || box.length !== 37 + 20 * n + SIG) return null;
  const signers = [];
  for (let i = 0; i < n; i++) signers.push('0x' + hx(box.subarray(37 + 20 * i, 57 + 20 * i)));
  if (new Set(signers).size !== n) return null;
  return { hash: hx(box.subarray(4, 36)), signers, sig: box.slice(37 + 20 * n) };
}
const vfy = (sig, m, pk) => { try { return dsa.verify(sig, m, pk); } catch { return false; } };
const counts = (s) => s === 'current' || s === 'earlier';

// Every agreement made for a file, oldest first, each with its status from the file's co-signs.
// creatorStatus is how the creator's key stood when they made it: 'current', 'earlier', 'revoked' or null.
// Only agreements whose creator signature counts get a status; the others are listed as not checking out.
export async function agreements(hash, f = fetch) {
  const h = norm(hash), ls = await B.logs([B.TOPIC.message, B.topicAddr(CS.fileAddress(h))], f), t = await B.times(ls, f);
  const cos = await CS.signers(h, f), good = new Map();
  for (const r of cos.rows) if (counts(r.status) && !r.again && !good.has(r.by)) good.set(r.by, r);
  const hist = {}, list = [];
  for (const l of ls) {
    const a = readAgreement(B.logBytes(l.data));
    if (!a || a.hash !== h) continue;
    const by = B.addrOf(l.topics[2]), at = B.base(l, t);
    if (!(by in hist)) hist[by] = await B.historyOf(by, f).catch(() => null);
    const hs = hist[by], m = msg(by, h, a.signers), k = hs ? hs.keys.slice().reverse().find((x) => vfy(a.sig, m, x.sigPk)) : null;
    const creatorStatus = k ? B.signerStatus(hs, k.sigPk, at.block) : null;
    const required = a.signers.map((addr) => ({ addr, cosign: good.get(addr) || null }));
    const done = required.filter((x) => x.cosign).length;
    list.push({
      ...at, by, keyId: k?.id || null, creatorStatus, valid: counts(creatorStatus),
      required, done, total: required.length, complete: counts(creatorStatus) && done === required.length,
      others: [...good.values()].filter((r) => !a.signers.includes(r.by)),
    });
  }
  return { hash: h, address: CS.fileAddress(h), agreements: list, cosign: cos };
}

// Create an agreement for a file hash: prepared and simulated, then you sign in your wallet. Like a co-sign, it
// needs the key this address has published, so anyone can check who set the signer list.
export async function prepareAgreement(me, hash, signers, opts = {}) {
  const h = norm(hash), list = parseSigners(signers), from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Create the agreement from the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Messages page first, so others can check who made the agreement.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  const ex = await agreements(h, opts.f);
  if (ex.agreements.some((a) => a.by === from && a.valid && a.total === list.length && a.required.every((x) => list.includes(x.addr)))) throw new Error('You already made an agreement for this file with these signers.');
  return { ...(await B.prepare(B.callSend(CS.fileAddress(h), agreementPayload(me, from, h, list)), { ...opts, from })), owner: from, hash: h, signers: list, address: CS.fileAddress(h) };
}
