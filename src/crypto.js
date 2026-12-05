// All cryptography in one place. Nothing here touches the network.
// Encryption: X-Wing (ML-KEM-768 + X25519 hybrid, FIPS 203) wraps a fresh AES-256-GCM key per message.
// Signatures: ML-DSA-65 (FIPS 204), plus SLH-DSA-SHA2-128f (FIPS 205, hash-based) where offered.
// Hashing: SHA3-256. Passphrase stretching: scrypt.
import { ml_kem768_x25519 as kem } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { gcm } from '@noble/ciphers/aes.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';

export const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const te = new TextEncoder(), td = new TextDecoder();
export const utf8 = (s) => te.encode(s), fromUtf8 = (b) => td.decode(b);
export const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export const b64u = (b) => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const kdf = (ikm, info, n = 32) => hkdf(sha3_256, ikm, utf8('qsafe/v1'), utf8(info), n);
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---- AES-256-GCM helpers (nonce || ciphertext+tag) ----
export function aeadSeal(key, data, aad = new Uint8Array()) { const n = rand(12); return concat(n, gcm(key, n, aad).encrypt(data)); }
export function aeadOpen(key, box, aad = new Uint8Array()) { return gcm(key, box.subarray(0, 12), aad).decrypt(box.subarray(12)); }

// ---- Identity: one random 32-byte seed. Every key is derived from it. ----
// Deliberately NOT derived from a wallet signature: ECDSA falls to a quantum computer, this must not.
export function identity(seed) {
  const k = kem.keygen(kdf(seed, 'kem', 32));
  const s = dsa.keygen(kdf(seed, 'sig', 32));
  const h = slh.keygen(kdf(seed, 'slh-dsa-128f', 48)); // hash-based signing key (FIPS 205)
  // Key card: 1216 + 1952 bytes, then the 32-byte SLH-DSA public key. The fingerprint covers only the
  // first 3168 bytes, so fingerprints made before 0.7 stay the same.
  const card = concat(k.publicKey, s.publicKey, h.publicKey);
  return { seed, kemPk: k.publicKey, kemSk: k.secretKey, sigPk: s.publicKey, sigSk: s.secretKey, hashPk: h.publicKey, hashSk: h.secretKey, card, id: fingerprint(card.subarray(0, CARD1)), notesKey: kdf(seed, 'notes') };
}
const CARD1 = 1216 + 1952;
export const HASH_ALG = 'SLH-DSA-SHA2-128f';
// Short id for an SLH-DSA public key, shown next to the main fingerprint.
export const hashId = (pk) => 'H-' + hex(sha3_256(pk)).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
export const newSeed = () => rand(32);
export function fingerprint(card) { const h = hex(sha3_256(card)).slice(0, 20).toUpperCase(); return h.match(/.{4}/g).join('-'); }
export function parseCard(str) {
  const b = unb64u(str.trim());
  if (b.length !== CARD1 && b.length !== CARD1 + 32) throw new Error('That is not a key card.');
  return { kemPk: b.subarray(0, 1216), sigPk: b.subarray(1216, CARD1), hashPk: b.length > CARD1 ? b.subarray(CARD1) : null, card: b, id: fingerprint(b.subarray(0, CARD1)) };
}

// ---- Lock the seed with a passphrase (stored on this device only) ----
const SCRYPT = { N: 2 ** 17, r: 8, p: 1, dkLen: 32 };
export async function lockSeed(seed, pass, onProgress) {
  const salt = rand(16);
  const key = await scryptAsync(utf8(pass.normalize('NFKC')), salt, { ...SCRYPT, onProgress });
  return { v: 1, salt: b64u(salt), box: b64u(aeadSeal(key, seed, utf8('seed'))) };
}
export async function unlockSeed(locked, pass, onProgress) {
  const key = await scryptAsync(utf8(pass.normalize('NFKC')), unb64u(locked.salt), { ...SCRYPT, onProgress });
  try { return aeadOpen(key, unb64u(locked.box), utf8('seed')); } catch { throw new Error('Wrong passphrase.'); }
}

// ---- Envelopes: sealed to one or more recipients, signed by the sender ----
// Layout (all binary, then base64url): MAGIC | header length | header JSON | recipients | body | signature
const MAGIC = utf8('QS1');
export function seal(me, recipients, payload, meta = {}) {
  const cek = rand(32);
  const header = utf8(JSON.stringify({ ...meta, from: b64u(me.sigPk), n: recipients.length, t: Date.now() }));
  const slots = recipients.map((r) => {
    const { cipherText, sharedSecret } = kem.encapsulate(r.kemPk);
    return concat(cipherText, aeadSeal(kdf(sharedSecret, 'wrap'), cek, header)); // 1120 + 12 + 48
  });
  const body = aeadSeal(cek, utf8(JSON.stringify(payload)), header);
  const hl = new Uint8Array(4); new DataView(hl.buffer).setUint32(0, header.length);
  const unsigned = concat(MAGIC, hl, header, ...slots, body);
  return b64u(concat(unsigned, dsa.sign(unsigned, me.sigSk)));
}
const SLOT = 1120 + 12 + 48, SIG = 3309;
export function inspect(str) {
  const b = unb64u(str.trim());
  if (!eq(b.subarray(0, 3), MAGIC)) throw new Error('Not a sealed envelope.');
  const hl = new DataView(b.buffer, b.byteOffset + 3, 4).getUint32(0);
  const header = b.subarray(7, 7 + hl), meta = JSON.parse(fromUtf8(header));
  const slots = [], start = 7 + hl;
  for (let i = 0; i < meta.n; i++) slots.push(b.subarray(start + i * SLOT, start + (i + 1) * SLOT));
  const unsigned = b.subarray(0, b.length - SIG), sig = b.subarray(b.length - SIG);
  const body = b.subarray(start + meta.n * SLOT, b.length - SIG);
  const fromPk = unb64u(meta.from);
  const signed = dsa.verify(sig, unsigned, fromPk);
  return { meta, header, slots, body, signed, fromPk, size: b.length };
}
export function open(me, str) {
  const e = inspect(str);
  if (!e.signed) throw new Error('Signature check failed: this envelope was altered.');
  for (const s of e.slots) {
    const ss = kem.decapsulate(s.subarray(0, 1120), me.kemSk);
    let cek; try { cek = aeadOpen(kdf(ss, 'wrap'), s.subarray(1120), e.header); } catch { continue; }
    return { ...e, payload: JSON.parse(fromUtf8(aeadOpen(cek, e.body, e.header))) };
  }
  throw new Error('This envelope was not sealed to your key.');
}
// Which public key signed it, as a short fingerprint (matches the sender's card when you know it).
export const signerId = (fromPk) => hex(sha3_256(fromPk)).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
