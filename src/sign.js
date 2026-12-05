// Quantum Signer: sign any file without encrypting it, so anyone can check who signed it and that
// not one byte has changed.
//
// The signature file (.qqs) carries a small header with the file's name, size and SHA3-256 hash plus the
// signer's full key card. A domain-separated SHA3-256 digest of that header is signed twice: with ML-DSA-65
// (FIPS 204, lattice-based) and with SLH-DSA-SHA2-128f (FIPS 205, hash-based). Checking needs only the
// original file and the .qqs file. No key, no account, no network.
//
// Layout: "QQS1" | header length (u32) | header JSON | ML-DSA-65 signature (3,309) | SLH-DSA signature (17,088)
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { parseCard, hashId, b64u, unb64u, hex, concat } from './crypto.js';

export const MAGIC = new Uint8Array([0x51, 0x51, 0x53, 0x31]); // "QQS1"
export const EXT = '.qqs';
export const MAX = 200 * 1024 * 1024;
const SIG = 3309, SIG2 = 17088;
const te = new TextEncoder(), td = new TextDecoder();
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const digest = (header) => { const h = sha3_256.create(); h.update(te.encode('quantaquill.sign/v1\n')); h.update(header); return h.digest(); };
const safeName = (n) => (String(n || 'file').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim() || 'file').slice(0, 180);
export const fileHash = (bytes) => hex(sha3_256(bytes));

// me: an identity from crypto.js (needs the SLH-DSA key, so 0.7 or later). bytes: the file to sign.
export function signFile(me, bytes, { name } = {}) {
  if (!me?.hashSk || me.card?.length !== 3200) throw new Error('This key has no SLH-DSA key.');
  if (bytes.length > MAX) throw new Error('Files up to 200 MB for now. This one is larger.');
  const head = { v: 1, name: safeName(name), size: bytes.length, sha3: fileHash(bytes), card: b64u(me.card), t: Date.now() };
  const header = te.encode(JSON.stringify(head));
  const d = digest(header);
  return concat(MAGIC, u32(header.length), header, dsa.sign(d, me.sigSk), slh.sign(d, me.hashSk));
}

// Reads a .qqs file and checks both signatures. With the original file, also checks that it matches.
// Returns every result separately so the page can say exactly what passed and what did not.
export function checkSignature(sig, bytes) {
  if (!(sig instanceof Uint8Array) || sig.length < 8 || !MAGIC.every((x, i) => sig[i] === x)) throw new Error('This is not a Quantaquill signature file (.qqs).');
  const hl = new DataView(sig.buffer, sig.byteOffset + 4, 4).getUint32(0);
  if (sig.length !== 8 + hl + SIG + SIG2) throw new Error('This signature file is damaged or cut short.');
  const header = sig.subarray(8, 8 + hl);
  let meta; try { meta = JSON.parse(td.decode(header)); } catch { throw new Error('This signature file is damaged.'); }
  if (meta.v !== 1 || typeof meta.card !== 'string' || typeof meta.sha3 !== 'string' || !/^[0-9a-f]{64}$/.test(meta.sha3) || !Number.isInteger(meta.size) || meta.size < 0) throw new Error('This signature file is damaged.');
  let card; try { card = parseCard(meta.card); } catch { throw new Error('This signature file is damaged.'); }
  if (!card.hashPk) throw new Error('This signature file is damaged.');
  const d = digest(header);
  const s1 = sig.subarray(8 + hl, 8 + hl + SIG), s2 = sig.subarray(8 + hl + SIG);
  let dsaOk = false, slhOk = false;
  try { dsaOk = dsa.verify(s1, d, card.sigPk); } catch { dsaOk = false; }
  try { slhOk = slh.verify(s2, d, card.hashPk); } catch { slhOk = false; }
  const fileOk = bytes ? bytes.length === meta.size && fileHash(bytes) === meta.sha3 : null;
  return { meta: { name: safeName(meta.name), size: meta.size, sha3: meta.sha3, t: meta.t }, id: card.id, hashId: hashId(card.hashPk), card: meta.card, sigPk: card.sigPk, dsaOk, slhOk, fileOk, ok: dsaOk && slhOk && fileOk === true };
}
