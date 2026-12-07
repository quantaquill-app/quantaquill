// Quantum Witness (0.20): a photo signed twice the moment it reaches Quantaquill, then recorded on chain.
//
// Signing happens on this device, with no network and no wallet:
//   statement = "quantaquill.witness/v1\nchain:4663\n" || SHA-256(file) || time (u64 ms, big-endian, this device's clock)
//   SLH-DSA-SHA2-128f (FIPS 205, hash-based) signs the statement.
//   ML-DSA-65 (FIPS 204) signs the statement || SHA-256(SLH-DSA signature), so it also vouches for the second signature.
// The proof file (.qqw) carries both signatures and the full key card, so anyone can check it offline with the photo:
//   "QQW1" | header length (u32) | header JSON | ML-DSA-65 signature (3,309) | SLH-DSA signature (17,088)
// The on-chain record is one QuillBook send(), 0 ETH, to the file address of 0.16:
//   "QQW1" || SHA-256(file) || time (8) || SHA-256(SLH-DSA signature) (32) || ML-DSA-65 signature     3,385 bytes
// The SLH-DSA signature (17,088 bytes) is larger than a QuillBook record allows, so only its hash goes on chain; the
// signature itself stays in the .qqw file and is checked against that hash and the signer's published key.
// What it proves: this exact file was signed by that key at the time it claims (device clock) and existed, unchanged,
// by the block time. It does not prove what the scene was, or that the file came straight from a camera.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { parseCard, hashId, b64u } from './crypto.js';
import * as B from './book.js';
import { fileAddress } from './cosign.js';

const te = new TextEncoder(), td = new TextDecoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQW1'), SIG = 3309, SIG2 = 17088;
export const LEN = 4 + 32 + 8 + 32 + SIG; // on-chain record
export const EXT = '.qqw';
export const MAX = 200 * 1024 * 1024;
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const rd64 = (b) => Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0));
const safeName = (n) => (String(n || 'photo').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim() || 'photo').slice(0, 180);
const norm = (h) => { const x = String(h).trim().toLowerCase().replace(/^0x/, ''); if (!/^[0-9a-f]{64}$/.test(x)) throw new Error('A file hash is 64 characters, 0-9 and a-f.'); return x; };
const stmt = (h, t) => cat(te.encode(`quantaquill.witness/v1\nchain:${B.CHAIN.id}\n`), unhx(h), u64(t));
const dmsg = (h, t, slhDigest) => cat(stmt(h, t), slhDigest);
const vfy = (alg, sig, m, pk) => { try { return alg.verify(sig, m, pk); } catch { return false; } };
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const fileHash = (bytes) => hx(sha256(bytes));

// Sign a photo (any file) right away. me: an identity with its SLH-DSA key (0.7 or later). t: when it arrived.
export function witness(me, bytes, { name, t = Date.now() } = {}) {
  if (!me?.hashSk || me.card?.length !== 3200) throw new Error('This key has no SLH-DSA key. Make a new key to use Witness.');
  if (!bytes.length) throw new Error('This file is empty.');
  if (bytes.length > MAX) throw new Error('Files up to 200 MB for now. This one is larger.');
  if (!Number.isSafeInteger(t) || t < 0) throw new Error('The time is not valid.');
  const h = fileHash(bytes), s2 = slh.sign(stmt(h, t), me.hashSk), dig = sha256(s2), s1 = dsa.sign(dmsg(h, t, dig), me.sigSk);
  const header = te.encode(JSON.stringify({ v: 1, name: safeName(name), size: bytes.length, sha256: h, t, card: b64u(me.card) }));
  return { hash: h, t, id: me.id, proof: cat(TAG, u32(header.length), header, s1, s2) };
}

// Read a .qqw file. Throws if it is not one, or damaged.
export function readProof(p) {
  if (!(p instanceof Uint8Array) || p.length < 8 || !same(p.subarray(0, 4), TAG)) throw new Error('This is not a Quantaquill witness file (.qqw).');
  const hl = new DataView(p.buffer, p.byteOffset + 4, 4).getUint32(0);
  if (p.length !== 8 + hl + SIG + SIG2) throw new Error('This witness file is damaged or cut short.');
  let m; try { m = JSON.parse(td.decode(p.subarray(8, 8 + hl))); } catch { throw new Error('This witness file is damaged.'); }
  if (m.v !== 1 || typeof m.card !== 'string' || !/^[0-9a-f]{64}$/.test(m.sha256 || '') || !Number.isInteger(m.size) || m.size < 1 || !Number.isSafeInteger(m.t) || m.t < 0) throw new Error('This witness file is damaged.');
  let card; try { card = parseCard(m.card); } catch { throw new Error('This witness file is damaged.'); }
  if (!card.hashPk) throw new Error('This witness file is damaged.');
  const s1 = p.slice(8 + hl, 8 + hl + SIG), s2 = p.slice(8 + hl + SIG);
  return { name: safeName(m.name), size: m.size, hash: m.sha256, t: m.t, card, id: card.id, hashId: hashId(card.hashPk), dsaSig: s1, slhSig: s2, slhDigest: sha256(s2) };
}

// Check a .qqw file on its own (offline): both signatures against the key card inside it, and the photo if given.
export function checkProof(p, bytes = null) {
  const w = readProof(p);
  const slhOk = vfy(slh, w.slhSig, stmt(w.hash, w.t), w.card.hashPk);
  const dsaOk = vfy(dsa, w.dsaSig, dmsg(w.hash, w.t, w.slhDigest), w.card.sigPk);
  const fileOk = bytes ? bytes.length === w.size && fileHash(bytes) === w.hash : null;
  return { name: w.name, size: w.size, hash: w.hash, t: w.t, id: w.id, hashId: w.hashId, dsaOk, slhOk, fileOk, ok: dsaOk && slhOk && fileOk === true };
}

// The on-chain record for a proof.
export function witnessPayload(p) { const w = typeof p.hash === 'string' && p.dsaSig ? p : readProof(p); return cat(TAG, unhx(w.hash), u64(w.t), w.slhDigest, w.dsaSig); }
export function readWitness(box) {
  if (box.length !== LEN || !same(box.subarray(0, 4), TAG)) return null;
  return { hash: hx(box.subarray(4, 36)), t: rd64(box.subarray(36, 44)), slhDigest: box.slice(44, 76), sig: box.slice(76) };
}

// Every witness record of a file, oldest first. Each row: who sent it, which of their keys made the ML-DSA-65
// signature and how that key stood at the block ('current', 'earlier', 'revoked' or null), the device time it claims,
// and, when the .qqw file is given, whether its SLH-DSA signature matches the record and the signer's published key.
export async function witnesses(hash, f = fetch, proof = null) {
  const h = norm(hash), w = proof ? readProof(proof) : null;
  const ls = await B.logs([B.TOPIC.message, B.topicAddr(fileAddress(h))], f), t = await B.times(ls, f), hist = {}, rows = [];
  for (const l of ls) {
    const r = readWitness(B.logBytes(l.data)); if (!r || r.hash !== h) continue;
    const by = B.addrOf(l.topics[2]), at = B.base(l, t);
    if (!(by in hist)) hist[by] = await B.historyOf(by, f).catch(() => null);
    const hs = hist[by], m = dmsg(h, r.t, r.slhDigest), k = hs ? hs.keys.slice().reverse().find((x) => vfy(dsa, r.sig, m, x.sigPk)) : null;
    const status = k ? B.signerStatus(hs, k.sigPk, at.block) : null, valid = status === 'current' || status === 'earlier';
    let slhOk = null; // null: no .qqw given, or it belongs to another record
    if (w && w.hash === h && w.t === r.t && same(w.slhDigest, r.slhDigest)) slhOk = !!k && !!k.hashPk && k.hashPk.length === 32 && vfy(slh, w.slhSig, stmt(h, r.t), k.hashPk);
    rows.push({ ...at, by, t: r.t, keyId: k?.id || null, status, valid, slhOk, ahead: r.t > at.time + 10 * 60 * 1000 });
  }
  return { hash: h, address: fileAddress(h), rows, valid: rows.filter((r) => r.valid).length };
}

// Record a witness proof on chain: prepared and simulated, then you sign in your wallet. Needs the key this address
// has published, so anyone can check the signatures against it.
export async function prepareWitness(me, proof, opts = {}) {
  const w = readProof(proof), from = opts.from || (await B.account(opts.eth));
  if (w.id !== me.id) throw new Error(`This photo was signed with key ${w.id}, not the key on this device (${me.id}).`);
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Record from the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Messages page first, so others can check the signatures.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  const s = await witnesses(w.hash, opts.f);
  if (s.rows.some((r) => r.by === from && r.t === w.t && r.valid)) throw new Error('This photo is already recorded from this address.');
  return { ...(await B.prepare(B.callSend(fileAddress(w.hash), witnessPayload(w)), { ...opts, from })), owner: from, hash: w.hash, t: w.t, address: fileAddress(w.hash) };
}
