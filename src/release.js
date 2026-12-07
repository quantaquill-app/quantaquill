// Quantum Release (0.21): sign a software release with post-quantum keys, check it anywhere, record it on chain.
//
// A release is a list of files and their SHA-256, written as QUILLSUMS, a plain text file in the sha256sum format:
//   # Quantaquill release manifest v1 · check with: quill release verify
//   # project: my-app
//   # version: v1.2.0
//   <sha256>  <file name>
// QUILLSUMS is then signed twice exactly as Witness (0.20) signs a file: SLH-DSA-SHA2-128f over its SHA-256 and the
// time, and ML-DSA-65 over that plus the hash of the SLH-DSA signature. The proof is QUILLSUMS.qqw, the same .qqw
// format, so it checks offline and can be recorded on chain with the same 0 ETH QuillBook record (3,385 bytes).
// Signing happens on the developer's own device. Checking needs no key: anyone, or a CI job, can run it.
// What it proves: every listed file is byte for byte what that key signed. It does not prove the code is safe, or that
// the key belongs to who you think: pin the key fingerprint you expect, or check the address that recorded it.
import * as W from './witness.js';

const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
export const SUMS = 'QUILLSUMS';
export const PROOF = SUMS + W.EXT;
export const SUMS_TXT = SUMS + '.txt'; // what some browsers and systems rename it to; read the same way
export const MAX_FILES = 1000;
const HEAD = '# Quantaquill release manifest v1 · check with: quill release verify';

// A file name as it is listed: forward slashes, relative, no "..", no control characters.
export function cleanName(n) {
  const s = String(n ?? '').replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  if (!s || s.length > 300 || /[\u0000-\u001f\u007f]/.test(s) || s.startsWith('/') || /^[a-zA-Z]:/.test(s) || s.split('/').some((p) => p === '' || p === '.' || p === '..'))
    throw new Error(`"${String(n ?? '').slice(0, 80)}" is not a file name that can be listed in a release.`);
  if (s === SUMS || s === PROOF || s === SUMS_TXT) throw new Error(`${s} is the release manifest itself and cannot be listed in it.`);
  return s;
}
const label = (v, what) => {
  if (v == null || v === '') return null;
  const s = String(v).trim();
  if (s.length > 100 || /[\u0000-\u001f\u007f]/.test(s)) throw new Error(`The ${what} must be one line, up to 100 characters.`);
  return s || null;
};
const hash64 = (h) => { const x = String(h).toLowerCase(); if (!/^[0-9a-f]{64}$/.test(x)) throw new Error('A file hash is 64 characters, 0-9 and a-f.'); return x; };

// QUILLSUMS from [{ name, hash }] (hash: SHA-256 hex). Sorted by name, so the same files always give the same bytes.
export function makeSums(entries, { project, version } = {}) {
  if (!Array.isArray(entries) || !entries.length) throw new Error('A release needs at least one file.');
  if (entries.length > MAX_FILES) throw new Error(`Up to ${MAX_FILES} files in one release.`);
  const rows = entries.map((e) => ({ name: cleanName(e.name), hash: hash64(e.hash) })).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (let i = 1; i < rows.length; i++) if (rows[i].name === rows[i - 1].name) throw new Error(`${rows[i].name} is listed twice.`);
  const p = label(project, 'project name'), v = label(version, 'version');
  const lines = [HEAD, ...(p ? [`# project: ${p}`] : []), ...(v ? [`# version: ${v}`] : []), ...rows.map((r) => `${r.hash}  ${r.name}`)];
  return te.encode(lines.join('\n') + '\n');
}

// Read QUILLSUMS. Throws if it is not one, or damaged.
export function parseSums(bytes) {
  let text; try { text = td.decode(bytes); } catch { throw new Error('This is not a QUILLSUMS file.'); }
  const lines = text.split('\n'); if (lines[lines.length - 1] === '') lines.pop();
  if (lines[0] !== HEAD) throw new Error('This is not a QUILLSUMS file.');
  let project = null, version = null; const files = [], seen = new Set();
  for (const l of lines.slice(1)) {
    let m;
    if ((m = /^# project: (.+)$/.exec(l)) && project == null && !files.length) project = m[1];
    else if ((m = /^# version: (.+)$/.exec(l)) && version == null && !files.length) version = m[1];
    else if ((m = /^([0-9a-f]{64})  (.+)$/.exec(l))) {
      const name = cleanName(m[2]); if (name !== m[2] || seen.has(name)) throw new Error('This QUILLSUMS file is damaged.');
      seen.add(name); files.push({ name, hash: m[1] });
    } else throw new Error('This QUILLSUMS file is damaged.');
  }
  if (!files.length) throw new Error('This QUILLSUMS file lists no files.');
  return { project, version, files };
}

// Sign a release on this device: QUILLSUMS and its .qqw proof. me: an identity with its SLH-DSA key (0.7 or later).
export function signRelease(me, entries, { project, version, t = Date.now() } = {}) {
  const sums = makeSums(entries, { project, version });
  const w = W.witness(me, sums, { name: SUMS, t });
  return { sums, proof: w.proof, hash: w.hash, t: w.t, id: w.id, files: parseSums(sums).files };
}

// Check a release offline. have: { name: sha256 } of the files you have (missing ones are left out).
// key: the key fingerprint you expect (optional, but without it any key's signature passes).
// Each file comes back 'ok', 'changed' or 'missing'. ok is true only when both signatures check out, the proof is for
// this exact QUILLSUMS, every listed file is present and unchanged, and the key matches when one is given.
export function checkRelease(sums, proof, have, { key } = {}) {
  const m = parseSums(sums), sig = W.checkProof(proof, sums);
  const files = m.files.map((f) => ({ ...f, state: !(f.name in have) ? 'missing' : have[f.name] === f.hash ? 'ok' : 'changed' }));
  const want = key ? String(key).trim().toUpperCase() : null, keyOk = want ? sig.id === want : null;
  const ok = sig.dsaOk && sig.slhOk && sig.fileOk === true && files.every((f) => f.state === 'ok') && keyOk !== false;
  return { project: m.project, version: m.version, id: sig.id, hashId: sig.hashId, t: sig.t, hash: sig.hash, dsaOk: sig.dsaOk, slhOk: sig.slhOk, proofOk: sig.fileOk === true, keyOk, files, ok };
}

// The on-chain side: witness records of this QUILLSUMS (0.20), with the SLH-DSA signature checked from the proof.
// recorded is true when a record that checks out was made with the same key and signing as this proof.
export async function releaseRecords(sums, proof, f = fetch) {
  const p = W.readProof(proof), s = await W.witnesses(W.fileHash(sums), f, proof);
  const mine = s.rows.filter((r) => r.valid && r.keyId === p.id && r.t === p.t && r.slhOk === true);
  return { ...s, recorded: mine.length > 0, by: mine.map((r) => r.by) };
}

// Record a signed release on chain: the same record as Witness, prepared and simulated, then signed in your wallet.
export const prepareRelease = (me, proof, opts) => W.prepareWitness(me, proof, opts);
