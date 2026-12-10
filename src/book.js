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
import { hkdf } from '@noble/hashes/hkdf.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s as slhs } from '@noble/post-quantum/slh-dsa.js';
import { fingerprint, hashId } from './crypto.js';

export const RPC = 'https://rpc.mainnet.chain.robinhood.com';
export const CHAIN = { id: 4663, hex: '0x1237', name: 'Robinhood Chain', explorer: 'https://robinhoodchain.blockscout.com' };
export const BOOK = '0x9493e1b2c605d91bc9c5c58ccbd4c60f78db6c89';
export const DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c'; // standard CREATE2 deployer
export const SALT = '0x6ca22bc7e6d66602fe415b8a63d192ae08bbed4e5f72bea92eebf9bb6c511363'; // keccak256("quantaquill.quillbook.v1")
export const START = 131_500_000; // no QuillBook record can be older than this block
const SPAN = 9_900_000; // the public RPC allows 10,000,000 blocks per eth_getLogs call

export const KIND = { notary: '51514e31', claim: '51514331', checkin: '51514831' }; // "QQN1", "QQC1", "QQH1" (0.31 Quantum Will check-in)
const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => { s = s.replace(/^0x/, ''); const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16); return o; };
const sig = (s) => hx(keccak_256(te.encode(s)));
export const TOPIC = { key: '0x' + sig('Key(address,bytes)'), note: '0x' + sig('Note(address,bytes4,bytes32)'), message: '0x' + sig('Message(address,address,bytes)') };
const SEL = { key: sig('publishKey(bytes)').slice(0, 8), note: sig('note(bytes4,bytes32)').slice(0, 8), send: sig('send(address,bytes)').slice(0, 8) };
export const MAX_BOX = 16384;
// send() boxes that are not sealed messages: a co-sign (0.16, "QQS1"), a receipt (0.17, "QQK1"), an agreement (0.18,
// "QQA1"), a vouch (0.19, "QQV1"), a witness (0.20, "QQW1"), a seal (0.22, "QQL1") or an agent profile (0.27, "QQI1").
// All are signed statements in the clear.
export const boxKind = (b) => (b.length > 4 && b[0] === 0x51 && b[1] === 0x51 && b[3] === 0x31 ? (b[2] === 0x53 ? 'cosign' : b[2] === 0x4b ? 'receipt' : b[2] === 0x41 ? 'agreement' : b[2] === 0x56 ? 'vouch' : b[2] === 0x57 ? 'witness' : b[2] === 0x4c ? 'seal' : b[2] === 0x49 ? 'agent' : 'message') : 'message');

export const isAddr = (s) => /^0x[0-9a-fA-F]{40}$/.test(String(s).trim());
export const isHash = (s) => /^(0x)?[0-9a-fA-F]{64}$/.test(String(s).trim());
export const short = (a) => a.slice(0, 6) + '…' + a.slice(-4);
export const txLink = (h) => `${CHAIN.explorer}/tx/${h}`;
const word = (h) => h.replace(/^0x/, '').toLowerCase().padStart(64, '0');
export const topicAddr = (a) => '0x' + word(a);

// ---------- calldata (pure) ----------
function bytesTail(b) { const h = hx(b); return word(b.length.toString(16)) + h.padEnd(Math.ceil(h.length / 64) * 64, '0'); }
export const MAX_KEY = 8192;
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

// ---------- key rotation and revocation (0.15, pure) ----------
// No new contract: rotations and revocations are more publishKey(bytes) records, told apart by length and a
// 4-byte tag.
//   key card  card (3200) || proof (3309)                                            6509 bytes (0.13)
//   rotate    "QQR1" || SHA3(old card) || SHA3(new card) || ML-DSA-65 sig by the OLD key  3377 bytes
//   revoke    "QQX1" || SHA3(card) || 0x01 || ML-DSA-65 sig by that key                   3346 bytes
//             "QQX1" || SHA3(card) || 0x00   (the key is lost: only the wallet stands behind it)  37 bytes
// A new key is "linked" when the key before it signed it over, before that older key was revoked. That check
// rests on ML-DSA alone, so it still holds if the wallet's ECDSA key is ever broken. A wallet-only change or
// revocation is shown as exactly that.
const RTAG = te.encode('QQR1'), XTAG = te.encode('QQX1'), ROT = 4 + 32 + 32 + PROOF, REV0 = 4 + 32 + 1, REV1 = REV0 + PROOF;
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const rotMsg = (owner, oldH, newH) => cat(te.encode(`quantaquill.rotate/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), oldH, newH);
const revMsg = (owner, h) => cat(te.encode(`quantaquill.revoke/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), h);
export const cardHash = (card) => sha3_256(card);
export function rotatePayload(oldKey, newCard, owner) {
  if (!oldKey?.card || oldKey.card.length !== CARD || newCard?.length !== CARD) throw new Error('Both keys need to be from 0.7 or later.');
  const oh = sha3_256(oldKey.card), nh = sha3_256(newCard);
  if (same(oh, nh)) throw new Error('The new key is the same as the old one.');
  return cat(RTAG, oh, nh, dsa.sign(rotMsg(owner, oh, nh), oldKey.sigSk));
}
// signer: the key being revoked, if you still have it. Without it the revocation rests on the wallet alone.
export function revokePayload(card, owner, signer = null) {
  const h = sha3_256(card);
  if (!signer) return cat(XTAG, h, new Uint8Array([0]));
  if (!same(sha3_256(signer.card), h)) throw new Error('That is not the key being revoked.');
  return cat(XTAG, h, new Uint8Array([1]), dsa.sign(revMsg(owner, h), signer.sigSk));
}
// ---------- Quantum Backup Key (0.24, pure) ----------
// A second, hash-based signing key for each key card: SLH-DSA-SHA2-128s (FIPS 205), derived from the same seed.
// SLH-DSA rests only on hash functions, so it does not share a weakness with ML-DSA (lattices). If ML-DSA is ever
// broken, the key history can still be checked with SLH-DSA alone. Its signatures are 7,856 bytes, so each record
// fits the contract's 8,192-byte limit in full: nothing is kept off chain.
//   endorse       "QQE1" || SHA3(card) || backup public key (32) || ML-DSA-65 sig by the card's own key        3377 bytes
//   backup        "QQB1" || SHA3(card) || backup public key (32) || SLH-DSA-128s sig by that backup key        7924 bytes
//   backup rotate "QQR2" || SHA3(old card) || SHA3(new card) || SLH-DSA-128s sig by the OLD card's backup key  7924 bytes
// Adding a backup key takes two records, endorse + backup: the card's ML-DSA key vouches for the backup key, and the
// backup key signs for itself. So someone who only holds the wallet key can't attach a backup key of their own.
// Rules, checked by every reader (the contract only stores the bytes):
//   - a backup counts once both records are on chain, after that card was published from the same address and
//     before it was revoked;
//   - the first backup to complete for a card is the one that counts; later ones are ignored, so a backup key can't be
//     swapped out later, even by someone who one day breaks ML-DSA or the wallet's ECDSA key;
//   - a backup rotate counts only if the old card's backup was complete before it, and before the old card was revoked.
const BTAG = te.encode('QQB1'), R2TAG = te.encode('QQR2'), ETAG = te.encode('QQE1'), BSIG = 7856, BREC = 4 + 32 + 32 + BSIG, EREC = 4 + 32 + 32 + PROOF;
const eMsg = (owner, h, bpk) => cat(te.encode(`quantaquill.endorse-backup/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), h, bpk);
const bMsg = (owner, h, bpk) => cat(te.encode(`quantaquill.backup/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), h, bpk);
const r2Msg = (owner, oldH, newH) => cat(te.encode(`quantaquill.rotate-backup/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), oldH, newH);
// The backup key of an identity: derived from its seed, so the recovery code brings it back too. Cached on `me`.
export function backupKey(me) {
  if (!me?.seed) throw new Error('Unlock your key first.');
  if (!me._bk) { const k = slhs.keygen(hkdf(sha3_256, me.seed, te.encode('qsafe/v1'), te.encode('slh-dsa-128s-backup'), 48)); me._bk = { pk: k.publicKey, sk: k.secretKey, id: backupId(k.publicKey) }; }
  return me._bk;
}
export const backupId = (pk) => 'B-' + hx(sha3_256(pk)).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
export function endorsePayload(me, owner) {
  if (!me?.card || me.card.length !== CARD) throw new Error('This key is from before 0.7. Make a new key first.');
  const k = backupKey(me), h = sha3_256(me.card);
  return cat(ETAG, h, k.pk, dsa.sign(eMsg(owner, h, k.pk), me.sigSk));
}
export function backupPayload(me, owner) {
  if (!me?.card || me.card.length !== CARD) throw new Error('This key is from before 0.7. Make a new key first.');
  const k = backupKey(me), h = sha3_256(me.card);
  return cat(BTAG, h, k.pk, slhs.sign(bMsg(owner, h, k.pk), k.sk));
}
export function backupRotatePayload(oldKey, newCard, owner) {
  if (!oldKey?.card || oldKey.card.length !== CARD || newCard?.length !== CARD) throw new Error('Both keys need to be from 0.7 or later.');
  const oh = sha3_256(oldKey.card), nh = sha3_256(newCard);
  if (same(oh, nh)) throw new Error('The new key is the same as the old one.');
  return cat(R2TAG, oh, nh, slhs.sign(r2Msg(owner, oh, nh), backupKey(oldKey).sk));
}
// ---------- Quantum Guard (0.25, pure) ----------
// Opt-in, per address. Once on, every change to the key waits and can be stopped:
//   guard   "QQG1" || SHA3(current card) || ML-DSA-65 sig by that card's key                                   3345 bytes
//   accept  "QQA1" || SHA3(current card) || SHA3(new card) || ML-DSA-65 sig by the NEW key                      3377 bytes
//   cancel  "QQC1" || SHA3(card) || 0x01 || ML-DSA-65 sig by the key in force                                   3346 bytes
//           "QQC1" || SHA3(card) || 0x02 || SLH-DSA-128s sig by the backup key of the key in force (0.24)        7893 bytes
// Rules, checked by every reader from 0.25 on (the contract only stores the bytes):
//   - Guard counts when the key in force signs it. It stays on: there is no record that turns it off.
//   - A new key waits 3 days (by block time) before it is in force. It counts only if the new key also proves it
//     holds itself, signing this exact change (accept) within those 3 days.
//   - A key this address published before can never come back while Guard is on.
//   - A revocation by the wallet alone also waits 3 days. One change can wait at a time.
//   - The key in force, or its backup key, can cancel a waiting change before its time is up.
// Records from before Guard was turned on are read as before.
export const GUARD_DELAY = 3 * 24 * 3600 * 1000;
const GTAG = te.encode('QQG1'), ATAG = te.encode('QQA1'), CTAG = te.encode('QQC1'), GREC = 4 + 32 + PROOF, AREC = 4 + 32 + 32 + PROOF, CREC1 = 4 + 32 + 1 + PROOF, CREC2 = 4 + 32 + 1 + BSIG;
const gMsg = (owner, h) => cat(te.encode(`quantaquill.guard/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\ndelay:259200\n`), h);
const aMsg = (owner, oldH, newH) => cat(te.encode(`quantaquill.accept/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), oldH, newH);
const cMsg = (owner, h) => cat(te.encode(`quantaquill.cancel/v1\nchain:${CHAIN.id}\nowner:${owner.toLowerCase()}\n`), h);
export function guardPayload(me, owner) {
  if (!me?.card || me.card.length !== CARD) throw new Error('This key is from before 0.7. Make a new key first.');
  const h = sha3_256(me.card); return cat(GTAG, h, dsa.sign(gMsg(owner, h), me.sigSk));
}
// signed by the NEW key: it proves this device holds it, for this one change
export function acceptPayload(newKey, oldCard, owner) {
  if (!newKey?.card || newKey.card.length !== CARD || oldCard?.length !== CARD) throw new Error('Both keys need to be from 0.7 or later.');
  const oh = sha3_256(oldCard), nh = sha3_256(newKey.card);
  if (same(oh, nh)) throw new Error('The new key is the same as the old one.');
  return cat(ATAG, oh, nh, dsa.sign(aMsg(owner, oh, nh), newKey.sigSk));
}
// target: the card of the waiting change (a new key, or the key a wallet-only revocation names).
// by: the key in force. backup: sign with its SLH-DSA backup key instead (slower, about 2 s).
export function cancelPayload(by, targetCard, owner, { backup = false } = {}) {
  const h = targetCard.length === 32 ? targetCard : sha3_256(targetCard);
  if (backup) return cat(CTAG, h, new Uint8Array([2]), slhs.sign(cMsg(owner, h), backupKey(by).sk));
  return cat(CTAG, h, new Uint8Array([1]), dsa.sign(cMsg(owner, h), by.sigSk));
}
const vfyS = (sig, msg, pk) => { try { return slhs.verify(sig, msg, pk); } catch { return false; } };
const tagged = (p, tag) => same(p.subarray(0, 4), tag);
export function readRecord(owner, payload) {
  if (payload.length === CARD + PROOF) { const k = readKey(owner, payload); return k ? { type: 'key', ...k, hash: sha3_256(k.card) } : null; }
  if (payload.length === BREC && tagged(payload, BTAG)) { const h = payload.slice(4, 36), pk = payload.slice(36, 68); return vfyS(payload.subarray(68), bMsg(owner, h, pk), pk) ? { type: 'backup', of: h, pk, id: backupId(pk) } : null; }
  if (payload.length === EREC && tagged(payload, ETAG)) return { type: 'endorse', of: payload.slice(4, 36), pk: payload.slice(36, 68), sig: payload.slice(68) };
  if (payload.length === BREC && tagged(payload, R2TAG)) return { type: 'rotate2', from: payload.slice(4, 36), to: payload.slice(36, 68), sig: payload.slice(68) };
  if (payload.length === GREC && tagged(payload, GTAG)) return { type: 'guard', of: payload.slice(4, 36), sig: payload.slice(36) };
  if (payload.length === AREC && tagged(payload, ATAG)) return { type: 'accept', from: payload.slice(4, 36), to: payload.slice(36, 68), sig: payload.slice(68) };
  if (tagged(payload, CTAG) && ((payload.length === CREC1 && payload[36] === 1) || (payload.length === CREC2 && payload[36] === 2))) return { type: 'cancel', of: payload.slice(4, 36), mode: payload[36], sig: payload.slice(37) };
  if (payload.length === ROT && tagged(payload, RTAG)) return { type: 'rotate', from: payload.slice(4, 36), to: payload.slice(36, 68), sig: payload.slice(68) };
  if ((payload.length === REV0 && payload[36] === 0) || (payload.length === REV1 && payload[36] === 1)) {
    if (tagged(payload, XTAG)) return { type: 'revoke', of: payload.slice(4, 36), signed: payload[36] === 1, sig: payload.length === REV1 ? payload.slice(37) : null };
  }
  return null;
}
const vfy = (sig, msg, pk) => { try { return dsa.verify(sig, msg, pk); } catch { return false; } };
// recs: an address's Key records in chain order, each { payload, block, time, tx }.
// opts.hashOnly: count only links signed with SLH-DSA backup keys, as if ML-DSA were broken (0.24).
export function buildHistory(owner, recs, { hashOnly = false, now = Date.now() } = {}) {
  const a = owner.toLowerCase(), keys = [], rots = [], revs = [], bks = [], r2s = [], ens = [], gds = [], acs = [], cns = [];
  let bad = 0;
  recs.forEach((r, i) => {
    const x = readRecord(a, r.payload), at = { block: r.block, time: r.time, tx: r.tx, i };
    if (!x) bad++;
    else if (x.type === 'key') keys.push({ ...x, ...at });
    else if (x.type === 'rotate') rots.push({ ...x, ...at });
    else if (x.type === 'backup') bks.push({ ...x, ...at });
    else if (x.type === 'rotate2') r2s.push({ ...x, ...at });
    else if (x.type === 'endorse') ens.push({ ...x, ...at });
    else if (x.type === 'guard') gds.push({ ...x, ...at });
    else if (x.type === 'accept') acs.push({ ...x, ...at });
    else if (x.type === 'cancel') cns.push({ ...x, ...at });
    else revs.push({ ...x, ...at });
  });
  const byHash = (h) => keys.filter((k) => same(k.hash, h));
  // a revocation counts if it names a key this address published; a signed one also needs that key's signature
  const revValid = revs.filter((v) => { const ks = byHash(v.of).filter((k) => k.i < v.i); return ks.length && (!v.signed || vfy(v.sig, revMsg(a, v.of), ks[0].sigPk)); });
  const revOk = [];
  const revokedAt = (h) => revOk.find((v) => same(v.of, h)) || null;
  // the backup that counts for a card: the first one completed (endorse + backup) after the card was published and
  // before it was revoked. `at` is the record that completed it.
  const backupOf = (h) => {
    const p = byHash(h)[0], r = revokedAt(h); if (!p) return null;
    const live = (x) => same(x.of, h) && x.i > p.i && (!r || x.i < r.i);
    let best = null;
    for (const b of bks.filter(live)) {
      const e = ens.find((x) => live(x) && same(x.pk, b.pk) && vfy(x.sig, eMsg(a, h, b.pk), p.sigPk));
      if (!e) continue;
      const at = Math.max(b.i, e.i); if (!best || at < best.at) best = { ...b, at, block: Math.max(b.block, e.block), time: b.i > e.i ? b.time : e.time, tx: b.i > e.i ? b.tx : e.tx };
    }
    return best;
  };
  // Walk the records in order. Without Guard every key and valid revocation takes effect at once, as before 0.25.
  // With Guard on, a change waits GUARD_DELAY and can be cancelled (see Quantum Guard above).
  const eff = [], blocked = [], evs = [...keys.map((x) => ['key', x]), ...revValid.map((x) => ['rev', x]), ...gds.map((x) => ['guard', x])].sort((x, y) => x[1].i - y[1].i);
  let guardOn = null, pending = null;
  const inForce = () => { const c = eff[eff.length - 1]; return c && !revokedAt(c.hash) ? c : null; };
  const cancelledBy = (P) => { const c = inForce(); if (!c) return null; const b = backupOf(c.hash), th = P.kind === 'key' ? P.rec.hash : P.rec.of;
    return cns.find((x) => x.i > P.rec.i && x.time < P.due && same(x.of, th) && (x.mode === 1 ? vfy(x.sig, cMsg(a, th), c.sigPk) : !!b && x.i > b.at && vfyS(x.sig, cMsg(a, th), b.pk))) || null; };
  const acceptOf = (P) => acs.find((x) => x.i > P.rec.i && x.time < P.due && same(x.from, P.prev.hash) && same(x.to, P.rec.hash) && vfy(x.sig, aMsg(a, x.from, x.to), P.rec.sigPk)) || null;
  const drop = (rec, kind, why, extra = {}) => blocked.push({ kind, why, rec, ...extra });
  const settle = (t) => {
    if (!pending || pending.due > t) return;
    const P = pending; pending = null; const c = cancelledBy(P);
    if (c) return drop(P.rec, P.kind, 'cancelled', { by: c });
    if (P.kind === 'key') { const ac = acceptOf(P); if (!ac) return drop(P.rec, 'key', 'unproven'); P.rec.accepted = { block: ac.block, time: ac.time, tx: ac.tx }; P.rec.since = P.due; eff.push(P.rec); }
    else { P.rec.since = P.due; revOk.push(P.rec); }
  };
  for (const [kind, e] of evs) {
    settle(e.time);
    if (kind === 'guard') { const c = inForce(); if (!guardOn && c && same(e.of, c.hash) && vfy(e.sig, gMsg(a, e.of), c.sigPk)) guardOn = e; continue; }
    if (!guardOn) { if (kind === 'key') eff.push(e); else revOk.push(e); continue; }
    const c = inForce();
    if (kind === 'key') {
      if (c && same(e.hash, c.hash)) continue; // the key in force, published again: nothing changes
      if (keys.some((k) => k.i < e.i && same(k.hash, e.hash))) { drop(e, 'key', 'reused'); continue; }
      if (pending) { drop(e, 'key', 'busy'); continue; }
      if (!c) { eff.push(e); continue; } // nothing in force (revoked): a new key is the only way back
      pending = { kind: 'key', rec: e, prev: c, due: e.time + GUARD_DELAY };
    } else {
      if (e.signed || !c || !same(e.of, c.hash)) { revOk.push(e); continue; } // signed by the key itself, or an old key
      if (pending) { drop(e, 'revoke', 'busy'); continue; }
      pending = { kind: 'revoke', rec: e, prev: c, due: e.time + GUARD_DELAY };
    }
  }
  settle(now);
  eff.forEach((k, n) => {
    const r = revokedAt(k.hash), b = backupOf(k.hash);
    k.revoked = r ? { block: r.block, time: r.time, tx: r.tx, signed: r.signed } : null;
    k.backup = b ? { id: b.id, pk: b.pk, block: b.block, time: b.time, tx: b.tx } : null;
    k.links = { dsa: false, slh: false };
    if (n === 0) { k.linked = 'first'; return; }
    const prev = eff[n - 1];
    if (same(prev.hash, k.hash)) { k.linked = 'same'; return; }
    const pr = revokedAt(prev.hash), pb = backupOf(prev.hash);
    k.links.dsa = rots.some((c) => same(c.from, prev.hash) && same(c.to, k.hash) && (!pr || c.i < pr.i) && vfy(c.sig, rotMsg(a, c.from, c.to), prev.sigPk));
    k.links.slh = !!pb && r2s.some((c) => same(c.from, prev.hash) && same(c.to, k.hash) && c.i > pb.at && (!pr || c.i < pr.i) && vfyS(c.sig, r2Msg(a, c.from, c.to), pb.pk));
    k.linked = (hashOnly ? k.links.slh : k.links.dsa || k.links.slh) ? 'linked' : 'wallet';
  });
  // a key published again shares its card, so it shares its backup
  const seen = new Set(); for (const k of keys) { const b = backupOf(k.hash); if (b) seen.add(b.i); }
  // records already on chain for the current card, so a half-done backup can be finished without repeating a step
  const last = eff[eff.length - 1], mine = (x) => last && same(x.of, last.hash);
  const endorsed = ens.filter((e) => mine(e) && vfy(e.sig, eMsg(a, last.hash, e.pk), last.sigPk)).map((e) => backupId(e.pk));
  const selfSigned = bks.filter(mine).map((b) => b.id);
  const pub = eff.map(({ i, hash, ...k }) => ({ ...k, hash: hx(hash) }));
  const cur = pub.length ? pub[pub.length - 1] : null;
  const at = (x) => (x ? { block: x.block, time: x.time, tx: x.tx } : null);
  const wait = pending ? { kind: pending.kind, id: pending.kind === 'key' ? pending.rec.id : null, of: hx(pending.kind === 'key' ? pending.rec.hash : pending.rec.of), ...at(pending.rec), due: pending.due, accepted: pending.kind === 'key' ? at(acceptOf(pending)) : null, cancelled: at(cancelledBy(pending)) } : null;
  const guard = { on: !!guardOn, since: at(guardOn), delay: GUARD_DELAY, pending: wait, blocked: blocked.map((b) => ({ kind: b.kind, why: b.why, id: b.kind === 'key' ? b.rec.id : null, of: hx(b.kind === 'key' ? b.rec.hash : b.rec.of), ...at(b.rec), by: at(b.by) })) };
  return { guard, endorsed, selfSigned, owner: a, keys: pub, current: cur, records: recs.length, invalid: bad, rotations: rots.length, revocations: revOk.length, backups: seen.size, backupsIgnored: bks.length - seen.size, hashRotations: r2s.length, hashOnly, certs: rots.map((c) => ({ from: hx(c.from), to: hx(c.to) })), certs2: r2s.map((c) => ({ from: hx(c.from), to: hx(c.to) })) };
}
// How a signing key relates to an address's history at a given block: 'current', 'earlier' (an older key, used
// while it was still in force), 'revoked' (used after it was revoked), or null (not one of its keys).
export function signerStatus(hist, sigPk, block = Infinity) {
  if (!hist) return null;
  const ks = hist.keys.filter((k) => same(k.sigPk, sigPk));
  if (!ks.length) return null;
  const k = ks[ks.length - 1];
  if (k.revoked && k.revoked.block <= block) return 'revoked';
  return k === hist.current ? 'current' : 'earlier';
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
export async function times(list, f) {
  const blocks = [...new Set(list.map((l) => l.blockNumber))], t = {};
  for (const b of blocks) { const k = await rpc('eth_getBlockByNumber', [b, false], f); t[b] = parseInt(k.timestamp, 16) * 1000; }
  return t;
}
export const base = (l, t) => ({ block: parseInt(l.blockNumber, 16), time: t[l.blockNumber], tx: l.transactionHash });
export const addrOf = (topic) => '0x' + topic.slice(-40);
export const kindName = (k) => (k === KIND.notary ? 'notary' : k === KIND.claim ? 'claim' : k === KIND.checkin ? 'checkin' : 'other');
const parseNote = (l, t) => ({ ...base(l, t), type: 'note', by: addrOf(l.topics[1]), kind: l.topics[2].slice(2, 10), name: kindName(l.topics[2].slice(2, 10)), hash: l.topics[3].slice(2) });

// The key history of an address, and its current key: the newest key card whose proof checks out. A current key
// that was revoked comes back with `revoked` set, and nothing should be sealed to it.
export async function historyOf(addr, f = fetch, opts = {}) {
  const a = addr.trim().toLowerCase(), ls = await logs([TOPIC.key, topicAddr(a)], f), t = await times(ls, f);
  return buildHistory(a, ls.map((l) => ({ payload: logBytes(l.data), ...base(l, t) })), opts);
}
export async function keyOf(addr, f = fetch) {
  const h = await historyOf(addr, f);
  return h.current ? { ...h.current, owner: h.owner, count: h.records, history: h } : null;
}

// 0.29: the key to seal a file or message to, for an address. Throws a plain reason when there is none to use.
export async function sealKeyOf(addr, f = fetch) {
  const a = String(addr).trim().toLowerCase();
  if (!isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const k = await keyOf(a, f);
  if (!k) throw new Error('This address has not published a Quantaquill key yet, so nothing can be sealed to it. Ask them to publish their key on the Messages page.');
  if (k.revoked) throw new Error('This address revoked its key, so nothing will be sealed to it. Ask them to publish a new one.');
  return { ...k, addr: a };
}

// 0.31 Quantum Will: a check-in is a Note of kind "QQH1" from the owner's address, with a fixed hash per address.
export const checkinHash = (addr) => hx(sha3_256(te.encode('quantaquill.will.checkin\n' + String(addr).trim().toLowerCase())));
export const callCheckin = (addr) => callNote(KIND.checkin, checkinHash(addr));
// The newest check-in of an address ({ time, block, tx, count }), or null.
export async function lastCheckin(addr, f = fetch) {
  const a = String(addr).trim().toLowerCase();
  if (!isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const ls = (await logs([TOPIC.note, topicAddr(a), '0x' + KIND.checkin.padEnd(64, '0')], f)).filter((l) => l.topics[3]?.slice(2) === checkinHash(a));
  if (!ls.length) return null;
  const l = ls[ls.length - 1], t = await times([l], f);
  return { ...base(l, t), count: ls.length };
}

// ---------- Quantum Lookup ----------
// An address: its published key, its notary and claim records, and how many messages it sent and received.
export async function byAddress(addr, f = fetch) {
  const a = addr.trim().toLowerCase();
  if (!isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const [notes, inbox, sent, key] = await Promise.all([
    logs([TOPIC.note, topicAddr(a)], f), logs([TOPIC.message, topicAddr(a)], f), logs([TOPIC.message, null, topicAddr(a)], f), keyOf(a, f),
  ]);
  const t = await times(notes, f), kinds = (ls) => ls.map((l) => boxKind(logBytes(l.data)));
  const ki = kinds(inbox), ko = kinds(sent), n = (a, k) => a.filter((x) => x === k).length;
  return { addr: a, key, notes: notes.map((l) => parseNote(l, t)).reverse(), received: n(ki, 'message'), sent: n(ko, 'message'), cosigned: n(ko, 'cosign'), receiptsGiven: n(ko, 'receipt'), receiptsGot: n(ki, 'receipt'), agreements: n(ko, 'agreement'), witnessed: n(ko, 'witness') };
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
    else if (l.topics[0] === TOPIC.key) {
      const o = addrOf(l.topics[1]), x = readRecord(o, logBytes(l.data));
      if (x?.type === 'rotate') records.push({ ...base(l, t), type: 'rotate', owner: o, from: hx(x.from), to: hx(x.to) });
      else if (x?.type === 'revoke') records.push({ ...base(l, t), type: 'revoke', owner: o, of: hx(x.of), signed: x.signed });
      else if (x?.type === 'backup') records.push({ ...base(l, t), type: 'backup', owner: o, of: hx(x.of), id: x.id });
      else if (x?.type === 'endorse') records.push({ ...base(l, t), type: 'endorse', owner: o, of: hx(x.of), id: backupId(x.pk) });
      else if (x?.type === 'rotate2') records.push({ ...base(l, t), type: 'rotate2', owner: o, from: hx(x.from), to: hx(x.to) });
      else if (x?.type === 'guard' || x?.type === 'accept' || x?.type === 'cancel') records.push({ ...base(l, t), type: x.type, owner: o, of: hx(x.of || x.to), mode: x.mode });
      else records.push({ ...base(l, t), type: 'key', owner: o, valid: !!x, id: x?.id });
    }
    else if (l.topics[0] === TOPIC.message) {
      const box = logBytes(l.data), k = boxKind(box);
      records.push({ ...base(l, t), type: k, to: addrOf(l.topics[1]), from: addrOf(l.topics[2]), size: box.length, box });
    }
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
