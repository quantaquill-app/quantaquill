// Quantum Co-sign (0.16): one file, many signers, checked on chain.
//
// Each signer sends one QuillBook record, 0 ETH: send(fileAddress, "QQS1" || SHA-256(file) || ML-DSA-65 signature).
//  - The file address is derived from the file's hash (keccak256 of a fixed label and the hash, last 20 bytes). It is
//    nobody's wallet; it only makes every co-sign of one file findable with a single eth_getLogs query.
//  - The signature covers the chain, the signer's address and the file hash, so it can't be moved to another
//    address or file. It is checked against the signer's key history (0.15): a key that was current or earlier
//    and not yet revoked at that block counts.
// The file itself never leaves the device; only its SHA-256 goes on chain.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import * as B from './book.js';

const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQS1'), SIG = 3309, LEN = 4 + 32 + SIG;
const norm = (h) => { const x = String(h).trim().toLowerCase().replace(/^0x/, ''); if (!/^[0-9a-f]{64}$/.test(x)) throw new Error('A file hash is 64 characters, 0-9 and a-f.'); return x; };
const msg = (signer, h) => cat(te.encode(`quantaquill.cosign/v1\nchain:${B.CHAIN.id}\nsigner:${signer.toLowerCase()}\n`), unhx(h));

export const fileAddress = (hash) => '0x' + hx(keccak_256(cat(te.encode('quantaquill.file/v1\n'), unhx(norm(hash))))).slice(-40);
export function cosignPayload(me, signer, hash) { const h = norm(hash); return cat(TAG, unhx(h), dsa.sign(msg(signer, h), me.sigSk)); }
export function readCosign(box) {
  if (box.length !== LEN || !TAG.every((x, i) => box[i] === x)) return null;
  return { hash: hx(box.subarray(4, 36)), sig: box.slice(36) };
}
const vfy = (sig, m, pk) => { try { return dsa.verify(sig, m, pk); } catch { return false; } };

// Everyone who co-signed a file, oldest first. Each row says which of the signer's keys made the signature and
// how that key stood at the time: 'current', 'earlier', 'revoked' (signed after it was revoked) or null (no key
// of theirs made it).
export async function signers(hash, f = fetch) {
  const h = norm(hash), ls = await B.logs([B.TOPIC.message, B.topicAddr(fileAddress(h))], f), t = await B.times(ls, f);
  const hist = {}, rows = [], seen = new Set();
  for (const l of ls) {
    const by = B.addrOf(l.topics[2]), c = readCosign(B.logBytes(l.data));
    if (!c || c.hash !== h) continue;
    if (!(by in hist)) hist[by] = await B.historyOf(by, f).catch(() => null);
    const hs = hist[by], m = msg(by, h), k = hs ? hs.keys.slice().reverse().find((x) => vfy(c.sig, m, x.sigPk)) : null;
    const row = { ...B.base(l, t), by, keyId: k?.id || null, status: k ? B.signerStatus(hs, k.sigPk, B.base(l, t).block) : null, again: seen.has(by) };
    if (k && row.status !== 'revoked') seen.add(by);
    rows.push(row);
  }
  const valid = rows.filter((r) => (r.status === 'current' || r.status === 'earlier') && !r.again);
  return { hash: h, address: fileAddress(h), rows, valid: valid.length };
}

// Co-sign a file hash with your key: prepared and simulated, then you sign in your wallet. Your key has to be the
// one this address has published, so anyone can check the signature against it.
export async function prepareCosign(me, hash, opts = {}) {
  const h = norm(hash), from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Co-sign from the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Messages page first, so others can check your signature.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  const s = await signers(h, opts.f);
  if (s.rows.some((r) => r.by === from && (r.status === 'current' || r.status === 'earlier'))) throw new Error('You already co-signed this file from this address.');
  return { ...(await B.prepare(B.callSend(fileAddress(h), cosignPayload(me, from, h)), { ...opts, from })), owner: from, hash: h, address: fileAddress(h) };
}
