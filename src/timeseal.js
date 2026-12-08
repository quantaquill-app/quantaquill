// Quantum Seal (0.22): seal an answer now, open it later. Nobody can read a sealed answer before its author opens it,
// and nobody can change it after sealing: the seal is a SHA3-256 commitment to a random 32-byte salt and the text.
//
// Every record is one QuillBook message (0 ETH), sent to the topic's address, so anyone can list a topic:
//   seal, signed:     "QQL1" | 0x01 | opens (u64 ms) | commitment (32) | ML-DSA-65 signature
//   seal, as holder:  "QQL1" | 0x02 | opens (u64 ms) | commitment (32) | pass length (u16) | ZK holder pass (JSON)
//   opening:          "QQL1" | 0x00 | commitment (32) | salt (32) | text length (u16) | text (UTF-8)
// A signed seal is checked against the author's key history (0.15), like a vouch. A holder seal carries a ZK holder
// pass (0.4) for this topic and this commitment: it proves a holder of at least 1,000,000 QUILL made it without
// saying which wallet, and its nullifier allows one counted seal per holder per topic.
// An opening counts when it matches a seal and its block is at or after the seal's opening time. Anyone holding
// the salt and text can post it; the commitment, not the sender, ties it to the seal.
// Honest limits: the opening time is a promise, not a lock. An author can open early (it is shown as early and not
// counted) or never. Groth16 (the holder pass) is not quantum-safe; SHA3-256 and ML-DSA-65 are.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256, keccak_256 } from '@noble/hashes/sha3.js';
import * as B from './book.js';

const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const rd64 = (b, o) => Number(new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0));
const TAG = te.encode('QQL1'), SIG = 3309;
export const MAX_TOPIC = 120, MAX_TEXT = 280, MAX_PASS = 4096;
export const OPEN_PREFIX = 'qql1:';
const clean = (s) => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').trim();
const bytesIn = (s, max, what) => { const t = clean(s), n = te.encode(t).length; if (!t) throw new Error(`Write the ${what} first.`); if (n > max) throw new Error(`The ${what} is up to ${max} bytes. This one is ${n}.`); return t; };
export const normTopic = (s) => bytesIn(s, MAX_TOPIC, 'topic');
export const normText = (s) => bytesIn(s, MAX_TEXT, 'answer');

// The topic's address: nobody's wallet, the same for everyone who types the same topic.
export const topicAddress = (topic) => '0x' + hx(keccak_256(te.encode('quantaquill.seal/v1\n' + normTopic(topic)))).slice(-40);
export const commit = (topic, salt, text) => sha3_256(cat(te.encode(`quantaquill.seal/v1\n${normTopic(topic)}\n`), salt, te.encode(normText(text))));
export const passScope = (topic) => 'quantaquill.seal/v1:' + normTopic(topic);
export const passMessage = (c, opens) => hx(c) + ':' + opens;
const smsg = (from, topic, c, opens) => cat(te.encode(`quantaquill.seal/v1\nchain:${B.CHAIN.id}\nfrom:${from.toLowerCase()}\ntopic:${normTopic(topic)}\nopens:${opens}\n`), c);

// Make a seal on this device. Keep `opening` (or the code): without it the answer can never be opened.
export function makeSeal(topic, text, opens, salt = crypto.getRandomValues(new Uint8Array(32))) {
  const tp = normTopic(topic), t = normText(text);
  if (!Number.isSafeInteger(opens) || opens <= 0) throw new Error('Choose when the answer opens.');
  if (!(salt instanceof Uint8Array) || salt.length !== 32) throw new Error('The salt is 32 bytes.');
  const c = commit(tp, salt, t);
  return { topic: tp, text: t, opens, salt, commitment: hx(c), code: openCode({ topic: tp, opens, salt, text: t }) };
}
const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
// The opening code: everything needed to open the seal, as one line to keep or share.
export function openCode({ topic, opens, salt, text }) { return OPEN_PREFIX + b64u(te.encode(JSON.stringify({ v: 1, topic, opens, salt: hx(salt), text }))); }
export function readCode(code) {
  const s = String(code).trim();
  if (!s.startsWith(OPEN_PREFIX)) throw new Error('This is not a Quantum Seal opening code (it starts with qql1:).');
  let j; try { j = JSON.parse(td.decode(unb64u(s.slice(OPEN_PREFIX.length)))); } catch { throw new Error('This opening code is damaged.'); }
  if (j.v !== 1 || !/^[0-9a-f]{64}$/.test(j.salt || '') || !Number.isSafeInteger(j.opens)) throw new Error('This opening code is damaged.');
  const seal = makeSeal(j.topic, j.text, j.opens, unhx(j.salt));
  return seal;
}

export function signedPayload(me, from, seal) { const c = unhx(seal.commitment); return cat(TAG, Uint8Array.of(1), u64(seal.opens), c, dsa.sign(smsg(from, seal.topic, c, seal.opens), me.sigSk)); }
export function holderPayload(seal, pass) {
  const p = te.encode(typeof pass === 'string' ? pass : JSON.stringify(pass));
  if (p.length > MAX_PASS) throw new Error('This holder pass is too large.');
  return cat(TAG, Uint8Array.of(2), u64(seal.opens), unhx(seal.commitment), Uint8Array.of(p.length >> 8, p.length & 255), p);
}
export function openPayload(seal) { const b = te.encode(seal.text); return cat(TAG, Uint8Array.of(0), unhx(seal.commitment), seal.salt, Uint8Array.of(b.length >> 8, b.length & 255), b); }

export function readSeal(box) {
  if (box.length < 6 || !TAG.every((x, i) => box[i] === x)) return null;
  const m = box[4];
  if (m === 1 && box.length === 5 + 8 + 32 + SIG) return { kind: 'seal', mode: 'signed', opens: rd64(box, 5), commitment: hx(box.subarray(13, 45)), sig: box.slice(45) };
  if (m === 2 && box.length > 47) {
    const n = (box[45] << 8) | box[46];
    if (n < 2 || n > MAX_PASS || box.length !== 47 + n) return null;
    let pass; try { pass = JSON.parse(td.decode(box.subarray(47))); } catch { return null; }
    return { kind: 'seal', mode: 'holder', opens: rd64(box, 5), commitment: hx(box.subarray(13, 45)), pass };
  }
  if (m === 0 && box.length > 71) {
    const n = (box[69] << 8) | box[70];
    if (n < 1 || n > MAX_TEXT || box.length !== 71 + n) return null;
    let text; try { text = td.decode(box.subarray(71)); } catch { return null; }
    if (clean(text) !== text) return null;
    return { kind: 'open', commitment: hx(box.subarray(5, 37)), salt: box.slice(37, 69), text };
  }
  return null;
}
const vfy = (sig, m, pk) => { try { return dsa.verify(sig, m, pk); } catch { return false; } };
const counts = (s) => s === 'current' || s === 'earlier';

// Every seal and opening for a topic, oldest first.
// checkPass(pass) checks a holder pass (the browser and the CLI pass in pass.js's verifyPass); without it, holder
// seals come back with holder: null (not checked).
// Each seal: valid (the signature or holder pass checks out), counted (valid, and the first of its author for this
// topic), opened ({ text, tx, block, time, early }) or null.
export async function sealsFor(topic, { f = fetch, checkPass = null } = {}) {
  const tp = normTopic(topic), ls = await B.logs([B.TOPIC.message, B.topicAddr(topicAddress(tp))], f), t = await B.times(ls, f);
  const hist = {}, seals = [], opens = [], authors = new Set();
  for (const l of ls) {
    const r = readSeal(B.logBytes(l.data)); if (!r) continue;
    const by = B.addrOf(l.topics[2]), at = B.base(l, t);
    if (r.kind === 'open') { opens.push({ ...at, by, ...r }); continue; }
    const row = { ...at, by, mode: r.mode, opens: r.opens, commitment: r.commitment, keyId: null, status: null, holder: null, nullifier: null, valid: false };
    if (r.mode === 'signed') {
      if (!(by in hist)) hist[by] = await B.historyOf(by, f).catch(() => null);
      const hs = hist[by], m = smsg(by, tp, unhx(r.commitment), r.opens), k = hs ? hs.keys.slice().reverse().find((x) => vfy(r.sig, m, x.sigPk)) : null;
      row.keyId = k?.id || null; row.status = k ? B.signerStatus(hs, k.sigPk, at.block) : null; row.valid = counts(row.status);
    } else {
      const p = r.pass, fits = p && p.s === passScope(tp) && p.t === passMessage(unhx(r.commitment), r.opens);
      row.nullifier = p && typeof p.n === 'string' ? p.n : null;
      if (!fits) { row.holder = { ok: false, why: 'The holder pass is for a different topic or answer.' }; }
      else if (checkPass) { row.holder = await checkPass(p).catch((e) => ({ ok: false, why: e.message })); row.valid = !!row.holder.ok; }
    }
    const who = row.mode === 'signed' ? 'a:' + by : 'n:' + row.nullifier;
    row.counted = row.valid && !authors.has(who) && !seals.some((s) => s.commitment === row.commitment && s.counted);
    if (row.counted) authors.add(who);
    row.opened = null; seals.push(row);
  }
  for (const o of opens) {
    const s = seals.find((x) => x.commitment === o.commitment && !x.opened); if (!s) continue;
    let ok = false; try { ok = hx(commit(tp, o.salt, o.text)) === o.commitment; } catch { ok = false; }
    if (!ok || o.block < s.block) continue;
    s.opened = { text: o.text, by: o.by, tx: o.tx, block: o.block, time: o.time, early: o.time < s.opens };
  }
  const counted = seals.filter((s) => s.counted), open = counted.filter((s) => s.opened && !s.opened.early);
  const tally = {}; for (const s of open) tally[s.opened.text] = (tally[s.opened.text] || 0) + 1;
  return { topic: tp, address: topicAddress(tp), seals, counted: counted.length, opened: open.length, waiting: counted.filter((s) => !s.opened).length, early: counted.filter((s) => s.opened?.early).length, tally };
}

// Seal with your key: prepared and simulated, then signed in your wallet. Needs the key this address published.
export async function prepareSigned(me, seal, opts = {}) {
  const from = opts.from || (await B.account(opts.eth)), cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Seal from the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Messages page first, so others can check your seal.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  return { ...(await B.prepare(B.callSend(topicAddress(seal.topic), signedPayload(me, from, seal)), { ...opts, from })), owner: from, seal };
}
// Seal as a holder, with a ZK holder pass made for passScope(topic) and passMessage(commitment, opens). Send it from
// any wallet: the pass does not say which holder you are, but the sending address is public.
export async function prepareHolder(seal, pass, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  if (pass.s !== passScope(seal.topic) || pass.t !== passMessage(unhx(seal.commitment), seal.opens)) throw new Error('This holder pass was made for a different seal.');
  return { ...(await B.prepare(B.callSend(topicAddress(seal.topic), holderPayload(seal, pass)), { ...opts, from })), owner: from, seal };
}
// Open a seal: anyone with the opening code can post it. Before the opening time it is shown as early and not counted.
export async function prepareOpen(seal, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  return { ...(await B.prepare(B.callSend(topicAddress(seal.topic), openPayload(seal)), { ...opts, from })), owner: from, seal };
}
