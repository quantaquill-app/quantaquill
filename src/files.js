// Sealed files: any file, encrypted in this browser to one or more Quantaquill keys.
//
// A fresh AES-256-GCM key encrypts the file in 1 MiB chunks. That key is wrapped to every recipient with
// X-Wing (ML-KEM-768 + X25519, FIPS 203), the same hybrid used for every other envelope in the app.
// Each chunk's associated data binds the header, its index and whether it is the last one, so chunks can't
// be reordered, dropped or cut off without the file failing to open. The sender signs a SHA3-256 digest of
// the whole sealed file with ML-DSA-65 (FIPS 204), so any change to any byte is caught. Version 2 files add a
// second signature over the same digest with SLH-DSA-SHA2-128f (FIPS 205), whose security rests on hash functions only.
//
// Layout: "QQF1" | header length (u32) | header JSON | n recipient slots | chunks | ML-DSA-65 signature
//         [ | SLH-DSA signature, version 2 only ]
// Nothing here touches the network.
import { ml_kem768_x25519 as kem } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { gcm } from '@noble/ciphers/aes.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';

export const MAGIC = new Uint8Array([0x51, 0x51, 0x46, 0x31]); // "QQF1"
export const EXT = '.qqf';
export const CHUNK = 1 << 20;
export const MAX = 200 * 1024 * 1024;
const SLOT = 1120 + 12 + 48, SIG = 3309, SIG2 = 17088, TAG = 16, NONCE = 12;
const te = new TextEncoder(), td = new TextDecoder();
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const kdf = (ikm, info) => hkdf(sha3_256, ikm, te.encode('qsafe/v1'), te.encode(info), 32);
const b64u = (b) => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const chunkAad = (header, i, last) => concat(header, u32(i), new Uint8Array([last ? 1 : 0]));
const count = (size) => Math.max(1, Math.ceil(size / CHUNK));
// Domain-separated digest that the sender signs.
const digest = (parts) => { const h = sha3_256.create(); h.update(te.encode('quantaquill.file/v1\n')); for (const p of parts) h.update(p); return h.digest(); };

// Clean a file name for the header and for saving: no paths, no control characters.
export const safeName = (n) => (String(n || 'file').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim() || 'file').slice(0, 180);

// me: an identity from crypto.js. recipients: objects with kemPk. bytes: the file.
// hash: also sign with SLH-DSA (needs me.hashPk / me.hashSk).
export function sealFile(me, recipients, bytes, { name, type, hash = false } = {}) {
  if (!recipients.length) throw new Error('Pick at least one key to seal the file to.');
  if (bytes.length > MAX) throw new Error('Files up to 200 MB for now. This one is larger.');
  const n = count(bytes.length);
  if (hash && !me.hashSk) throw new Error('This key has no SLH-DSA key.');
  const head = { v: hash ? 2 : 1, name: safeName(name), type: String(type || '').slice(0, 100), size: bytes.length, chunk: CHUNK, n: recipients.length, from: b64u(me.sigPk), t: Date.now() };
  if (hash) head.slh = b64u(me.hashPk);
  const header = te.encode(JSON.stringify(head));
  const cek = rand(32);
  const slots = recipients.map((r) => {
    const { cipherText, sharedSecret } = kem.encapsulate(r.kemPk);
    const nn = rand(NONCE);
    return concat(cipherText, nn, gcm(kdf(sharedSecret, 'file-wrap'), nn, header).encrypt(cek));
  });
  const parts = [MAGIC, u32(header.length), header, ...slots];
  for (let i = 0; i < n; i++) {
    const nn = rand(NONCE);
    parts.push(nn, gcm(cek, nn, chunkAad(header, i, i === n - 1)).encrypt(bytes.subarray(i * CHUNK, Math.min(bytes.length, (i + 1) * CHUNK))));
  }
  const d = digest(parts);
  parts.push(dsa.sign(d, me.sigSk));
  if (hash) parts.push(slh.sign(d, me.hashSk));
  return concat(...parts);
}

// Reads the header and checks the signature. Needs no key.
export function inspectFile(b) {
  if (!(b instanceof Uint8Array) || b.length < 8 || !MAGIC.every((x, i) => b[i] === x)) throw new Error('This is not a Quantaquill sealed file.');
  const hl = new DataView(b.buffer, b.byteOffset + 4, 4).getUint32(0);
  if (8 + hl > b.length) throw new Error('This sealed file is damaged.');
  const header = b.subarray(8, 8 + hl);
  let meta; try { meta = JSON.parse(td.decode(header)); } catch { throw new Error('This sealed file is damaged.'); }
  if ((meta.v !== 1 && meta.v !== 2) || (meta.v === 2 && typeof meta.slh !== 'string') || !Number.isInteger(meta.n) || meta.n < 1 || !Number.isInteger(meta.size) || meta.size < 0 || meta.chunk !== CHUNK) throw new Error('This sealed file is damaged.');
  const start = 8 + hl, nc = count(meta.size);
  const bodyLen = nc * (NONCE + TAG) + meta.size;
  const sigLen = SIG + (meta.v === 2 ? SIG2 : 0);
  if (b.length !== start + meta.n * SLOT + bodyLen + sigLen) throw new Error('This sealed file is damaged or cut short.');
  const fromPk = unb64u(meta.from);
  const end = b.length - sigLen, d = digest([b.subarray(0, end)]);
  const signed = dsa.verify(b.subarray(end, end + SIG), d, fromPk);
  let hashPk = null, hashSigned = null;
  if (meta.v === 2) { hashPk = unb64u(meta.slh); hashSigned = hashPk.length === 32 && slh.verify(b.subarray(end + SIG), d, hashPk); }
  const slots = []; for (let i = 0; i < meta.n; i++) slots.push(b.subarray(start + i * SLOT, start + (i + 1) * SLOT));
  return { meta, header, slots, body: b.subarray(start + meta.n * SLOT, end), fromPk, signed, hashPk, hashSigned, size: b.length };
}

export function openFile(me, b) {
  const e = inspectFile(b);
  if (!e.signed) throw new Error('Signature check failed: this file was changed after it was sealed.');
  if (e.hashSigned === false) throw new Error('SLH-DSA signature check failed: this file was changed after it was sealed.');
  let cek = null;
  for (const s of e.slots) {
    const ss = kem.decapsulate(s.subarray(0, 1120), me.kemSk);
    try { cek = gcm(kdf(ss, 'file-wrap'), s.subarray(1120, 1132), e.header).decrypt(s.subarray(1132)); break; } catch { /* not this slot */ }
  }
  if (!cek) throw new Error('This file was not sealed to your key.');
  const out = new Uint8Array(e.meta.size), n = count(e.meta.size);
  let p = 0;
  for (let i = 0; i < n; i++) {
    const len = Math.min(CHUNK, e.meta.size - i * CHUNK);
    const nn = e.body.subarray(p, p + NONCE), ct = e.body.subarray(p + NONCE, p + NONCE + len + TAG);
    out.set(gcm(cek, nn, chunkAad(e.header, i, i === n - 1)).decrypt(ct), i * CHUNK);
    p += NONCE + len + TAG;
  }
  return { ...e, data: out };
}

export const fileHash = (b) => hex(sha256(b));
