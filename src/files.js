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
import * as C from './crypto.js';

export const MAGIC = new Uint8Array([0x51, 0x51, 0x46, 0x31]); // "QQF1"
export const EXT = '.qqf';
export const CHUNK = 1 << 20;
export const MAX = 200 * 1024 * 1024;
const SLOT = 1120 + 12 + 48, GSLOT = 1120 + 12 + 33 + 16, SIG = 3309, SIG2 = 17088, TAG = 16, NONCE = 12;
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
export function sealFile(me, recipients, bytes, { name, type, hash = false, files = 0, guardians = null } = {}) {
  if (guardians) checkGuardians(guardians);
  if (!recipients.length && !guardians) throw new Error('Pick at least one key to seal the file to.');
  if (bytes.length > MAX) throw new Error('Files up to 200 MB for now. This one is larger.');
  const n = count(bytes.length);
  if (hash && !me.hashSk) throw new Error('This key has no SLH-DSA key.');
  const head = { v: hash ? 2 : 1, name: safeName(name), type: String(type || '').slice(0, 100), size: bytes.length, chunk: CHUNK, n: recipients.length, from: b64u(me.sigPk), t: Date.now() };
  if (hash) head.slh = b64u(me.hashPk);
  if (files > 1) head.files = files;
  if (guardians) head.g = { k: guardians.need, n: guardians.keys.length, ids: guardians.keys.map((g) => kemId(g.kemPk)), id: b64u(rand(16)) };
  if (guardians?.will) head.g.will = { a: guardians.will.addr.trim().toLowerCase(), d: guardians.will.days };
  const header = te.encode(JSON.stringify(head));
  const cek = rand(32);
  const slots = recipients.map((r) => {
    const { cipherText, sharedSecret } = kem.encapsulate(r.kemPk);
    const nn = rand(NONCE);
    return concat(cipherText, nn, gcm(kdf(sharedSecret, 'file-wrap'), nn, header).encrypt(cek));
  });
  if (guardians) split(cek, guardians.need, guardians.keys.length).forEach((sh, i) => {
    const { cipherText, sharedSecret } = kem.encapsulate(guardians.keys[i].kemPk);
    const nn = rand(NONCE);
    slots.push(concat(cipherText, nn, gcm(kdf(sharedSecret, 'file-guard'), nn, concat(header, Uint8Array.of(i))).encrypt(sh)));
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
  const g = meta.g;
  if (g !== undefined && (!g || !Number.isInteger(g.k) || !Number.isInteger(g.n) || g.n < 2 || g.n > MAX_GUARDIANS || g.k < 2 || g.k > g.n || !Array.isArray(g.ids) || g.ids.length !== g.n || typeof g.id !== 'string' || (g.will !== undefined && !okWill(g.will)))) throw new Error('This sealed file is damaged.');
  if ((meta.v !== 1 && meta.v !== 2) || (meta.v === 2 && typeof meta.slh !== 'string') || !Number.isInteger(meta.n) || meta.n < (g ? 0 : 1) || !Number.isInteger(meta.size) || meta.size < 0 || meta.chunk !== CHUNK) throw new Error('This sealed file is damaged.');
  const start = 8 + hl, nc = count(meta.size);
  const bodyLen = nc * (NONCE + TAG) + meta.size;
  const sigLen = SIG + (meta.v === 2 ? SIG2 : 0);
  const gl = g ? g.n * GSLOT : 0;
  if (b.length !== start + meta.n * SLOT + gl + bodyLen + sigLen) throw new Error('This sealed file is damaged or cut short.');
  const fromPk = unb64u(meta.from);
  const end = b.length - sigLen, d = digest([b.subarray(0, end)]);
  const signed = dsa.verify(b.subarray(end, end + SIG), d, fromPk);
  let hashPk = null, hashSigned = null;
  if (meta.v === 2) { hashPk = unb64u(meta.slh); hashSigned = hashPk.length === 32 && slh.verify(b.subarray(end + SIG), d, hashPk); }
  const slots = []; for (let i = 0; i < meta.n; i++) slots.push(b.subarray(start + i * SLOT, start + (i + 1) * SLOT));
  const gslots = []; const g0 = start + meta.n * SLOT; if (g) for (let i = 0; i < g.n; i++) gslots.push(b.subarray(g0 + i * GSLOT, g0 + (i + 1) * GSLOT));
  return { meta, header, slots, gslots, guard: g || null, fileId: g ? hex(sha3_256(header)).slice(0, 16).toUpperCase() : null, body: b.subarray(g0 + gl, end), fromPk, signed, hashPk, hashSigned, size: b.length };
}

export function openFile(me, b, { shares = null } = {}) {
  const e = inspectFile(b);
  if (!e.signed) throw new Error('Signature check failed: this file was changed after it was sealed.');
  if (e.hashSigned === false) throw new Error('SLH-DSA signature check failed: this file was changed after it was sealed.');
  let cek = null;
  for (const s of e.slots) {
    const ss = kem.decapsulate(s.subarray(0, 1120), me.kemSk);
    try { cek = gcm(kdf(ss, 'file-wrap'), s.subarray(1120, 1132), e.header).decrypt(s.subarray(1132)); break; } catch { /* not this slot */ }
  }
  if (!cek && e.guard && shares) cek = combine(shares, e.guard.k);
  if (!cek && e.guard) {
    const mine = me ? guardianIndex(me, e) : -1;
    const err = new Error(mine >= 0 ? `You are guardian ${mine + 1} of ${e.guard.n} for this file. It opens only with ${e.guard.k} of ${e.guard.n} guardian shares. You can release your share to the person who should open it.` : `This file is protected by Vault Guardians. It opens with ${e.guard.k} of ${e.guard.n} guardian shares.`);
    err.code = 'guardians'; err.guardian = mine; err.info = e; throw err;
  }
  if (!cek) throw new Error('This file was not sealed to your key.');
  const out = new Uint8Array(e.meta.size), n = count(e.meta.size);
  let p = 0;
  for (let i = 0; i < n; i++) {
    const len = Math.min(CHUNK, e.meta.size - i * CHUNK);
    const nn = e.body.subarray(p, p + NONCE), ct = e.body.subarray(p + NONCE, p + NONCE + len + TAG);
    let pt; try { pt = gcm(cek, nn, chunkAad(e.header, i, i === n - 1)).decrypt(ct); } catch (x) { if (shares) throw new Error('These shares do not open this file. They may be from another file, or a share is wrong.'); throw x; }
    out.set(pt, i * CHUNK);
    p += NONCE + len + TAG;
  }
  return { ...e, data: out };
}

export const fileHash = (b) => hex(sha256(b));

// ---------- 0.29: many files in one sealed file ----------
// Several files are packed into one plain ZIP (stored, no compression) before sealing, so after opening they can
// be saved one by one here, or the whole .zip can be opened with any tool. The header says how many files it holds.
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
export const crc32 = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
export const MAX_FILES = 500;
// A path inside the bundle: folders kept, but no "..", no leading slash, no control characters.
export const safePath = (n) => String(n || '').replace(/\\/g, '/').split('/').map((p) => p.replace(/[\u0000-\u001f\u007f]/g, '').trim()).filter((p) => p && p !== '.' && p !== '..').join('/').slice(0, 400) || 'file';
const le = (n, w) => { const b = new Uint8Array(w); for (let i = 0; i < w; i++) b[i] = (n >>> (8 * i)) & 255; return b; };
// files: [{ name, bytes }]. Names that repeat get " (2)", " (3)" … so nothing is overwritten.
export function bundle(files) {
  if (!files.length) throw new Error('Pick at least one file.');
  if (files.length > MAX_FILES) throw new Error(`Up to ${MAX_FILES} files at a time.`);
  const total = files.reduce((n, f) => n + f.bytes.length, 0);
  if (total > MAX) throw new Error('Files up to 200 MB in total for now.');
  const seen = new Set(), local = [], central = []; let off = 0;
  for (const f of files) {
    let name = safePath(f.name);
    if (seen.has(name.toLowerCase())) { const dot = name.lastIndexOf('.') > name.lastIndexOf('/') ? name.lastIndexOf('.') : name.length; let i = 2; while (seen.has(`${name.slice(0, dot)} (${i})${name.slice(dot)}`.toLowerCase())) i++; name = `${name.slice(0, dot)} (${i})${name.slice(dot)}`; }
    seen.add(name.toLowerCase());
    const nb = te.encode(name), crc = crc32(f.bytes), sz = f.bytes.length;
    const common = concat(le(20, 2), le(0x800, 2), le(0, 2), le(0, 2), le(0x21, 2), le(crc, 4), le(sz, 4), le(sz, 4), le(nb.length, 2), le(0, 2));
    local.push(le(0x04034b50, 4), common, nb, f.bytes);
    central.push(concat(le(0x02014b50, 4), le(20, 2), common, le(0, 2), le(0, 2), le(0, 2), le(0, 4), le(off, 4), nb));
    off += 30 + nb.length + sz;
  }
  const cd = concat(...central);
  return concat(...local, cd, le(0x06054b50, 4), le(0, 2), le(0, 2), le(files.length, 2), le(files.length, 2), le(cd.length, 4), le(off, 4), le(0, 2));
}
// Reads a stored ZIP made by bundle() (or any ZIP without compression). Returns null for anything else, so the
// caller can still offer to save it as it is.
export function unbundle(b) {
  try {
    if (b.length < 22) return null;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength), r16 = (o) => dv.getUint16(o, true), r32 = (o) => dv.getUint32(o, true);
    let e = b.length - 22; while (e >= 0 && r32(e) !== 0x06054b50) e--; if (e < 0) return null;
    const n = r16(e + 10), cdOff = r32(e + 16); if (n > MAX_FILES) return null;
    const out = []; let p = cdOff;
    for (let i = 0; i < n; i++) {
      if (r32(p) !== 0x02014b50) return null;
      const method = r16(p + 10), crc = r32(p + 16), csz = r32(p + 20), usz = r32(p + 24), nl = r16(p + 28), xl = r16(p + 30), cl = r16(p + 32), lo = r32(p + 42);
      const raw = td.decode(b.subarray(p + 46, p + 46 + nl)), name = safePath(raw);
      p += 46 + nl + xl + cl;
      if (raw.endsWith('/')) continue; // a folder entry
      if (method !== 0 || csz !== usz || r32(lo) !== 0x04034b50) return null;
      const start = lo + 30 + r16(lo + 26) + r16(lo + 28), bytes = b.subarray(start, start + usz);
      if (bytes.length !== usz || crc32(bytes) !== crc) return null;
      out.push({ name, bytes });
    }
    return out;
  } catch { return null; }
}
// Seal several files as one: a bundle with a .zip name, and the count in the header.
export function sealFiles(me, recipients, files, { name, hash = false, guardians = null } = {}) {
  if (files.length === 1) return sealFile(me, recipients, files[0].bytes, { name: files[0].name, type: files[0].type, hash, guardians });
  const z = bundle(files);
  return sealFile(me, recipients, z, { name: (safeName(name || `${files.length} files`).replace(/\.zip$/i, '')) + '.zip', type: 'application/zip', hash, files: files.length, guardians });
}

// ---------- 0.29: see a file before you save it ----------
// Only these open in the page. Anything else can only be saved. The type is taken from the name, never from the
// sealed header alone, and the page builds the preview with that fixed type.
const IMG = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', bmp: 'image/bmp' };
const TXT = new Set(['txt', 'md', 'csv', 'tsv', 'json', 'log', 'xml', 'yml', 'yaml', 'ini', 'toml', 'asc', 'pem', 'sol', 'js', 'mjs', 'ts', 'py', 'rs', 'go', 'sh', 'html', 'css']);
export const PREVIEW_TEXT = 512 * 1024;
export function previewKind(name) {
  const x = (String(name).split('.').pop() || '').toLowerCase();
  if (IMG[x]) return { kind: 'image', type: IMG[x] };
  if (x === 'pdf') return { kind: 'pdf', type: 'application/pdf' };
  if (TXT.has(x)) return { kind: 'text', type: 'text/plain' };
  return null;
}

// ---------- 0.30: Vault Guardians ----------
// The file key is split with Shamir's secret sharing over GF(256) into one share per guardian, any k of which
// rebuild it (fewer reveal nothing about it, whatever the computer). Each share is wrapped to its guardian's key
// with X-Wing like any other slot, with the header and the guardian's position as associated data. Opening needs
// k shares: each guardian opens the sealed file, takes out their share and releases it, sealed and signed, to
// the person who should open it (a .qqg file). That person loads k releases and the file opens. Shares are never
// sent anywhere by the app.
export const MAX_GUARDIANS = 10, GEXT = '.qqg';
const kemId = (pk) => hex(sha3_256(pk)).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
function checkGuardians(g) {
  const n = g?.keys?.length || 0;
  if (n < 2) throw new Error('Pick at least 2 guardians.');
  if (n > MAX_GUARDIANS) throw new Error(`Up to ${MAX_GUARDIANS} guardians.`);
  if (new Set(g.keys.map((k) => kemId(k.kemPk))).size !== n) throw new Error('The same guardian key is picked twice.');
  if (!Number.isInteger(g.need) || g.need < 2 || g.need > n) throw new Error(`Guardians needed must be from 2 to ${n}.`);
  if (g.will) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(String(g.will.addr || '').trim())) throw new Error('Quantum Will needs your 0x address: connect your wallet.');
    if (!Number.isInteger(g.will.days) || g.will.days < WILL_MIN || g.will.days > WILL_MAX) throw new Error(`Quantum Will: pick from ${WILL_MIN} to ${WILL_MAX} days.`);
  }
}

// ---------- 0.31: Quantum Will ----------
// A guardian file can carry a will: the owner's 0x address and a number of days. The owner checks in now and then
// with a QuillBook record from that address. Guardians can release their shares only once the owner has gone that
// many days without a check-in (counted from the newest check-in, or from the time the file was sealed). The rule is
// in the signed header, so nobody can change it, and the Quantaquill app and CLI refuse to release a share early.
// It does not lock the share with math: guardians are still people you trust, and the will says when they may act.
export const WILL_MIN = 7, WILL_MAX = 3650, DAY = 86400000;
const okWill = (w) => !!w && /^0x[0-9a-f]{40}$/.test(w.a) && Number.isInteger(w.d) && w.d >= WILL_MIN && w.d <= WILL_MAX;
// e: inspectFile result. last: the owner's newest check-in ({ time } in ms) or null. Returns null if no will.
export function willStatus(e, last, now = Date.now()) {
  const w = e?.guard?.will; if (!w) return null;
  const from = Math.max(e.meta.t || 0, last?.time || 0), dueAt = from + w.d * DAY, quiet = Math.max(0, now - from);
  return { addr: w.a, days: w.d, from, checkedIn: !!(last && last.time >= (e.meta.t || 0)), lastTime: last?.time || null, quietDays: Math.floor(quiet / DAY), dueAt, due: now >= dueAt, leftDays: Math.max(0, Math.ceil((dueAt - now) / DAY)), file: e.fileId };
}
// GF(256) with the AES polynomial
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 255; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0), gdiv = (a, b) => (a ? EXP[LOG[a] + 255 - LOG[b]] : 0);
// share = x (1..n) || 32 bytes
export function split(secret, k, n) {
  const coef = rand((k - 1) * secret.length), out = [];
  for (let x = 1; x <= n; x++) {
    const sh = new Uint8Array(1 + secret.length); sh[0] = x;
    for (let j = 0; j < secret.length; j++) { let y = 0; for (let d = k - 2; d >= 0; d--) y = gmul(y ^ coef[d * secret.length + j], x); sh[1 + j] = y ^ secret[j]; }
    out.push(sh);
  }
  return out;
}
export function combine(shares, k) {
  const uniq = []; for (const s of shares) if (s && s.length === 33 && s[0] && !uniq.some((u) => u[0] === s[0])) uniq.push(s);
  if (uniq.length < k) throw new Error(`This file needs ${k} different guardian shares. ${uniq.length} loaded so far.`);
  const use = uniq.slice(0, k), out = new Uint8Array(32);
  for (let i = 0; i < k; i++) {
    let l = 1; for (let m = 0; m < k; m++) if (m !== i) l = gmul(l, gdiv(use[m][0], use[m][0] ^ use[i][0]));
    for (let j = 0; j < 32; j++) out[j] ^= gmul(use[i][1 + j], l);
  }
  return out;
}
// Which guardian (0-based) this key is, or -1.
export function guardianIndex(me, e) { const id = kemId(me.kemPk); return e.guard ? e.guard.ids.indexOf(id) : -1; }
// A guardian takes out their own share.
export function guardianShare(me, b) {
  const e = inspectFile(b);
  if (!e.signed || e.hashSigned === false) throw new Error('Signature check failed: this file was changed after it was sealed.');
  if (!e.guard) throw new Error('This file has no guardians.');
  for (let i = 0; i < e.gslots.length; i++) {
    const s = e.gslots[i], ss = kem.decapsulate(s.subarray(0, 1120), me.kemSk);
    try { return { share: gcm(kdf(ss, 'file-guard'), s.subarray(1120, 1132), concat(e.header, Uint8Array.of(i))).decrypt(s.subarray(1132)), index: i, info: e }; } catch { /* not this one */ }
  }
  throw new Error('You are not a guardian of this file.');
}
// Release that share to one person, sealed to their key and signed by the guardian. Text, saved as .qqg.
// A file with a will needs its status (willStatus, from the owner's check-ins on chain): before it is due, no release.
export function releaseShare(me, b, to, { will = null } = {}) {
  const { share, index, info } = guardianShare(me, b);
  if (info.guard.will) {
    if (!will || will.file !== info.fileId || will.addr !== info.guard.will.a) { const err = new Error('This file has a Quantum Will: check the owner\'s check-ins on chain before releasing.'); err.code = 'will'; throw err; }
    if (!will.due) { const err = new Error(`Quantum Will: the owner has gone ${will.quietDays} of ${will.days} days without a check-in. Guardians can release in ${will.leftDays} day${will.leftDays === 1 ? '' : 's'}.`); err.code = 'will'; err.will = will; throw err; }
  }
  return { text: C.seal(me, [{ kemPk: to.kemPk }], { k: 'qqg1', file: info.fileId, share: b64u(share) }, { kind: 'guardian-share', file: info.fileId, g: index + 1 }), index, info };
}
// The person opening the file reads a release made for them.
export function readRelease(me, text, e) {
  let o; try { o = C.open(me, String(text).trim()); } catch (e) { if (/not sealed to your key/.test(e.message)) throw new Error('This guardian share was not sealed to your key: it was released to someone else.'); if (/Not a sealed|altered/.test(e.message)) throw new Error('This is not a guardian share, or it was changed.'); throw new Error('This is not a guardian share.'); }
  if (o.payload?.k !== 'qqg1' || typeof o.payload.share !== 'string') throw new Error('This is not a guardian share.');
  if (e && o.payload.file !== e.fileId) throw new Error('This guardian share is for another file.');
  const share = unb64u(o.payload.share);
  if (share.length !== 33) throw new Error('This guardian share is damaged.');
  return { share, x: share[0], signer: C.signerId(o.fromPk), file: o.payload.file };
}
