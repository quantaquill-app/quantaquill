// Quantum CLI (0.14): Quantaquill from the terminal. Built into one file, dist/quill.mjs. Node.js 20 or later.
// The same code and file formats as the browser: .qqs signatures, .qqf sealed files, QuillBook records.
// Your key is a file on your machine, locked with your passphrase (scrypt + AES-256-GCM). The CLI never touches a
// wallet key and never sends a transaction: lookup and inbox only read the public Robinhood Chain RPC.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import * as C from '../src/crypto.js';
import * as G from '../src/sign.js';
import * as F from '../src/files.js';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as CS from '../src/cosign.js';
import * as AG from '../src/agreements.js';
import * as V from '../src/vouch.js';
import * as W from '../src/witness.js';

export const VERSION = '0.20.0';
const KEYFILE = process.env.QUILL_KEY || path.join(os.homedir(), '.quantaquill', 'key.json');
const out = (s = '') => process.stdout.write(s + '\n');
const fail = (s) => { process.stderr.write('quill: ' + s + '\n'); process.exit(1); };
const when = (t) => new Date(t).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
const sha256 = (b) => createHash('sha256').update(b).digest('hex');

const HELP = `Quantaquill CLI ${VERSION}: quantum-safe tools from your terminal.

  quill key new                    make a key, locked with a passphrase
  quill key import                 bring your key from quantaquill.com (recovery code)
  quill key show                   fingerprint and key card
  quill sign <file>                sign with ML-DSA-65 + SLH-DSA, writes <file>.qqs
  quill verify <file> [sig.qqs]    check a signature and that the file is unchanged
  quill seal <file> --to <0x…|card> [--to …]
                                   seal for an address that published its key, or a key card;
                                   sealed to you too. Writes <file>.qqf
  quill open <file.qqf> [--out f]  open a sealed file with your key
  quill hash <file>                SHA-256, as used by the Notary
  quill lookup <0x…|hash|tx|file>  Quantum Lookup on Robinhood Chain
  quill history <0x…>              key history: published, rotated, revoked
  quill cosigners <file|hash>      who co-signed a file on QuillBook
  quill agreement <file|hash>      agreements for a file: who must sign, who has
  quill vouches <0x…> [--by]       vouches for an address (--by: vouches it wrote)
  quill witness <file> [proof.qqw] witness records of a photo; with the .qqw, SLH-DSA too
  quill witness <file> --sign      sign it now (ML-DSA-65 + SLH-DSA), writes <file>.qqw
  quill inbox <0x…> [--sent]       read your Quantum Messages (and receipts)
  quill notary <file> <tx>         check a file against its notary record

  Key file: ${KEYFILE} (set QUILL_KEY to use another).
  Passphrase: asked for, or from QUILL_PASSPHRASE.
  Lookup and inbox read rpc.mainnet.chain.robinhood.com. Nothing else is contacted.`;

// ---------- prompts ----------
function ask(q, hidden = false) {
  return new Promise((res) => {
    const i = process.stdin;
    process.stderr.write(q);
    if (!i.isTTY) { let d = ''; i.setEncoding('utf8'); i.on('data', (c) => { d += c; const n = d.indexOf('\n'); if (n >= 0) { i.pause(); i.removeAllListeners('data'); res(d.slice(0, n).replace(/\r$/, '')); } }); i.resume(); return; }
    i.setRawMode(true); i.resume(); i.setEncoding('utf8'); let s = '';
    const on = (c) => {
      for (const ch of c) {
        if (ch === '\r' || ch === '\n') { i.setRawMode(false); i.pause(); i.removeListener('data', on); process.stderr.write('\n'); return res(s); }
        if (ch === '\u0003') { process.stderr.write('\n'); process.exit(130); }
        if (ch === '\u007f' || ch === '\b') { if (s) { s = s.slice(0, -1); if (!hidden) process.stderr.write('\b \b'); } continue; }
        s += ch; if (!hidden) process.stderr.write(ch);
      }
    };
    i.on('data', on);
  });
}
const passphrase = async (q = 'Passphrase: ') => process.env.QUILL_PASSPHRASE || ask(q, true);

// ---------- key ----------
async function saveKey(seed) {
  if (fs.existsSync(KEYFILE)) fail(`${KEYFILE} already exists. Move it away first, or set QUILL_KEY.`);
  const p = await passphrase('New passphrase (12+ characters): ');
  if (p.length < 12) fail('Use a passphrase of 12 characters or more.');
  if (!process.env.QUILL_PASSPHRASE && (await ask('Again: ', true)) !== p) fail('The passphrases do not match.');
  process.stderr.write('Locking (scrypt)…\n');
  fs.mkdirSync(path.dirname(KEYFILE), { recursive: true, mode: 0o700 });
  fs.writeFileSync(KEYFILE, JSON.stringify(await C.lockSeed(seed, p)), { mode: 0o600 });
  return C.identity(seed);
}
async function loadKey() {
  if (!fs.existsSync(KEYFILE)) fail(`No key at ${KEYFILE}. Run: quill key new  (or: quill key import)`);
  const locked = JSON.parse(fs.readFileSync(KEYFILE, 'utf8'));
  try { return C.identity(await C.unlockSeed(locked, await passphrase())); } catch (e) { fail(e.message); }
}
const unhex = (s) => Uint8Array.from(s.match(/../g), (h) => parseInt(h, 16));

// ---------- helpers ----------
const read = (f) => { if (!f) fail('Give a file.'); if (!fs.existsSync(f)) fail(`No such file: ${f}`); return new Uint8Array(fs.readFileSync(f)); };
function writeNew(f, bytes) { if (fs.existsSync(f)) fail(`${f} already exists. Move it away first.`); fs.writeFileSync(f, bytes); return f; }
function opts(args) {
  const o = { _: [], to: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--to') o.to.push(args[++i]); else if (a === '--out') o.out = args[++i]; else if (a === '--sent') o.sent = true; else if (a === '--by') o.by = true; else if (a === '--sign') o.sign = true; else o._.push(a);
  }
  return o;
}
async function recipient(x) {
  if (!x) fail('--to needs an address or a key card.');
  if (B.isAddr(x)) {
    const k = await B.keyOf(x);
    if (!k) fail(`${x} has not published a Quantaquill key.`);
    if (k.revoked) fail(`${x} revoked its key ${k.id}. Nothing will be sealed to it until it publishes a new one.`);
    process.stderr.write(`${B.short(x.toLowerCase())} → key ${k.id}, published ${when(k.time)}\n`);
    return k;
  }
  try { const c = C.parseCard(fs.existsSync(x) ? fs.readFileSync(x, 'utf8') : x); process.stderr.write(`key card → ${c.id}\n`); return c; } catch { fail('--to is neither an address nor a key card.'); }
}
const linkWord = { first: 'first key', linked: 'signed over by the key before it', wallet: 'published by the wallet only, not signed over', same: 'published again' };
function printLookup(r) {
  const note = (n) => `  ${n.name.padEnd(7)} ${n.hash}${n.legacy ? '  (before 0.12)' : ''}\n          by ${n.by} · ${when(n.time)} · block ${n.block}\n          ${B.txLink(n.tx)}`;
  if (r.type === 'address') {
    out(r.addr);
    const k = r.key, n = k ? k.history.keys.length : 0;
    out(!k ? 'key      none published (can’t receive Quantum Messages yet)'
      : k.revoked ? `key      ${k.id} · REVOKED ${when(k.revoked.time)}${k.revoked.signed ? ' (signed by the key)' : ' (by the wallet only)'}`
      : `key      ${k.id} · hash key ${k.hashId} · ${when(k.time)}${n > 1 ? ` · ${linkWord[k.linked]}` : ''}`);
    if (n > 1) out(`history  ${n} keys · see: quill history ${r.addr}`);
    out(`messages ${r.received} received · ${r.sent} sent${r.cosigned ? ` · ${r.cosigned} co-signed` : ''}${r.receiptsGiven ? ` · ${r.receiptsGiven} receipts given` : ''}${r.agreements ? ` · ${r.agreements} agreements made` : ''}${r.witnessed ? ` · ${r.witnessed} photos witnessed` : ''}`);
    out(r.notes.length ? 'records\n' + r.notes.map(note).join('\n') : 'records  none on QuillBook');
  } else if (r.type === 'hash') {
    out(r.notes.length ? `${r.hash}\nrecorded ${r.notes.length}×\n` + r.notes.map(note).join('\n') : `${r.hash}\nno record of this hash on QuillBook (records before 0.12 show up by transaction hash only)`);
  } else {
    out(`transaction ${r.tx} · from ${r.from} · block ${r.block}`);
    for (const x of r.records) out(x.type === 'note' ? note(x) : x.type === 'cosign' ? `  cosign  ${x.from} · file ${CS.readCosign(x.box)?.hash || '?'}` : x.type === 'vouch' ? (V.readVouch(x.box)?.kind === 'withdraw' ? `  vouch withdrawn ${x.from} → ${x.to}` : `  vouch   ${x.from} → ${x.to} · "${V.readVouch(x.box)?.text || '?'}"`) : x.type === 'witness' ? `  witness ${x.from} · photo ${W.readWitness(x.box)?.hash || '?'} · signed ${W.readWitness(x.box) ? when(W.readWitness(x.box).t) : '?'} (device clock)` : x.type === 'agreement' ? `  agreement ${x.from} · ${AG.readAgreement(x.box)?.signers.length || '?'} signers · file ${AG.readAgreement(x.box)?.hash || '?'}` : x.type === 'receipt' ? `  receipt ${x.from} → ${x.to} · ${MS.readReceipt(x.box)?.status || '?'} · for ${MS.readReceipt(x.box)?.tx || '?'}` : x.type === 'rotate' ? `  rotate  ${x.owner} · old key signs over to a new one` : x.type === 'revoke' ? `  revoke  ${x.owner} · ${x.signed ? 'signed by the key' : 'by the wallet only'}` : x.type === 'key' ? `  key     ${x.valid ? x.id : 'proof does not check out'} · ${x.owner}` : `  message ${x.from} → ${x.to} · ${x.size} bytes, sealed`);
  }
}

// ---------- commands ----------
export async function main(argv) {
  const [cmd, ...rest] = argv, o = opts(rest);
  switch (cmd) {
    case undefined: case 'help': case '-h': case '--help': return out(HELP);
    case 'version': case '--version': case '-v': return out(VERSION);
    case 'key': {
      const sub = o._[0];
      if (sub === 'new') { const me = await saveKey(C.newSeed()); out(`Key made: ${me.id}\nSaved to ${KEYFILE}.\nWrite down your recovery code with: quill key show --recovery`); return; }
      if (sub === 'import') {
        const code = (await ask('Recovery code (64 characters, shown on quantaquill.com/keys): ', true)).replace(/\s+/g, '').toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(code)) fail('A recovery code has 64 characters (0-9, a-f).');
        const me = await saveKey(unhex(code)); out(`Key imported: ${me.id}\nSaved to ${KEYFILE}.`); return;
      }
      if (sub === 'show') {
        const me = await loadKey();
        out(`fingerprint ${me.id}\nhash key    ${C.hashId(me.hashPk)}\nkey card    ${C.b64u(me.card)}`);
        if (rest.includes('--recovery')) out(`recovery    ${C.hex(me.seed).match(/.{4}/g).join(' ')}\n            Anyone with this code has your key. Keep it offline.`);
        return;
      }
      return fail('quill key new | import | show');
    }
    case 'sign': {
      const f = o._[0], bytes = read(f), me = await loadKey();
      const sig = G.signFile(me, bytes, { name: path.basename(f) });
      out(`Signed ${path.basename(f)} with ${me.id}\n→ ${writeNew(o.out || f + G.EXT, sig)}`); return;
    }
    case 'verify': {
      const f = o._[0], s = o._[1] || f + G.EXT;
      let r; try { r = G.checkSignature(read(s), read(f)); } catch (e) { fail(e.message); }
      out(`${r.dsaOk ? '✓' : '✗'} ML-DSA-65 signature\n${r.slhOk ? '✓' : '✗'} SLH-DSA signature\n${r.fileOk ? '✓' : '✗'} file unchanged (SHA3-256 ${r.meta.sha3.slice(0, 16)}…)\nsigner ${r.id} · hash key ${r.hashId} · signed ${when(r.meta.t)}`);
      if (!r.ok) process.exit(1); return;
    }
    case 'seal': {
      const f = o._[0], bytes = read(f);
      if (!o.to.length) fail('Who is it for? Add --to <0x address or key card>.');
      const rs = []; for (const x of o.to) rs.push(await recipient(x));
      const me = await loadKey();
      const sealed = F.sealFile(me, [...rs, { kemPk: me.kemPk }], bytes, { name: path.basename(f), hash: true });
      out(`Sealed for ${rs.length} key${rs.length > 1 ? 's' : ''} and you\n→ ${writeNew(o.out || f + F.EXT, sealed)}`); return;
    }
    case 'open': {
      const f = o._[0], me = await loadKey();
      let r; try { r = F.openFile(me, read(f)); } catch (e) { fail(e.message); }
      const dest = o.out || path.join(path.dirname(f), F.safeName(r.meta.name));
      out(`✓ signature checked${r.hashSigned ? ' (ML-DSA-65 + SLH-DSA)' : ' (ML-DSA-65)'} · signer ${C.signerId(r.fromPk)}${r.fromPk.length === me.sigPk.length && r.fromPk.every((x, i) => x === me.sigPk[i]) ? ' (you)' : ''}\n→ ${writeNew(dest, r.data)}`); return;
    }
    case 'hash': return out(sha256(read(o._[0])));
    case 'lookup': {
      const q = o._[0]; if (!q) fail('quill lookup <0x address | hash | transaction | file>');
      const query = fs.existsSync(q) && !B.isAddr(q) && !B.isHash(q) ? sha256(fs.readFileSync(q)) : q;
      try {
        const r = await B.lookup(query); printLookup(r);
        if (r.type === 'address') { const v = await V.vouchesFor(r.addr).catch(() => null); if (v && v.rows.length) out(`vouched for by ${v.active} · see: quill vouches ${r.addr}`); }
        if (r.type === 'hash') { const c = await CS.signers(r.hash).catch(() => null); if (c && c.rows.length) out(`co-signed by ${c.valid} · see: quill cosigners ${r.hash}`); const g = await AG.agreements(r.hash).catch(() => null); if (g && g.agreements.length) out(`${g.agreements.length} agreement${g.agreements.length > 1 ? 's' : ''} · see: quill agreement ${r.hash}`); const w = await W.witnesses(r.hash).catch(() => null); if (w && w.rows.length) out(`witnessed by ${w.valid} · see: quill witness <file>`); }
      } catch (e) { fail(e.message); } return;
    }
    case 'history': {
      const a = o._[0]; if (!B.isAddr(a || '')) fail('quill history <0x address>');
      let h; try { h = await B.historyOf(a); } catch (e) { fail(e.message); }
      out(a.toLowerCase());
      if (!h.keys.length) return out('no Quantaquill key published');
      h.keys.forEach((k, i) => {
        out(`${String(i + 1).padStart(2)}. ${k.id} · ${linkWord[k.linked]}${k === h.current && !k.revoked ? ' · CURRENT' : ''}`);
        out(`    published ${when(k.time)} · block ${k.block} · ${B.txLink(k.tx)}`);
        if (k.revoked) out(`    revoked ${when(k.revoked.time)} · ${k.revoked.signed ? 'signed by the key' : 'by the wallet only'} · ${B.txLink(k.revoked.tx)}`);
      });
      if (h.invalid) out(`(${h.invalid} record${h.invalid > 1 ? 's' : ''} that did not check out, ignored)`);
      return;
    }
    case 'cosigners': {
      const q = o._[0]; if (!q) fail('quill cosigners <file | SHA-256 hash>');
      const h = B.isHash(q) && !fs.existsSync(q) ? q : sha256(read(q));
      let c; try { c = await CS.signers(h); } catch (e) { fail(e.message); }
      out(`file ${c.hash}`);
      if (!c.rows.length) return out('no co-signers on QuillBook');
      out(`co-signed by ${c.valid} signer${c.valid === 1 ? '' : 's'} (ML-DSA-65, checked against each key history)`);
      const lab = { current: '✓ current key', earlier: '✓ earlier key, before a rotation', revoked: '✗ signed after the key was revoked' };
      for (const r of c.rows) out(`  ${r.by} · ${r.status ? lab[r.status] : '✗ matches no key this address published'}${r.again ? ' · again' : ''}${r.keyId ? ' · ' + r.keyId : ''}\n    ${when(r.time)} · block ${r.block} · ${B.txLink(r.tx)}`);
      return;
    }
    case 'agreement': case 'agreements': {
      const q = o._[0]; if (!q) fail('quill agreement <file | SHA-256 hash>');
      const h = B.isHash(q) && !fs.existsSync(q) ? q : sha256(read(q));
      let g; try { g = await AG.agreements(h); } catch (e) { fail(e.message); }
      out(`file ${g.hash}`);
      if (!g.agreements.length) return out(`no agreement on QuillBook${g.cosign.valid ? ` · co-signed by ${g.cosign.valid}, see: quill cosigners ${g.hash}` : ''}`);
      g.agreements.forEach((a, i) => {
        if (!a.valid) return out(`${i + 1}. ✗ does not check out · set by ${a.by} · ${a.creatorStatus === 'revoked' ? 'made after the key was revoked' : 'list changed, or no key of theirs made it'}\n   ${B.txLink(a.tx)}`);
        out(`${i + 1}. ${a.complete ? '✓ COMPLETE' : `${a.done} of ${a.total} signed`} · set by ${a.by} · ${a.creatorStatus === 'earlier' ? 'earlier key' : 'current key'} ${a.keyId}`);
        out(`   ${when(a.time)} · block ${a.block} · ${B.txLink(a.tx)}`);
        for (const x of a.required) out(`   ${x.cosign ? '✓' : '·'} ${x.addr}${x.cosign ? ` · signed ${when(x.cosign.time)}` : ' · waiting'}`);
        if (a.others.length) out(`   also signed, not on the list: ${a.others.map((r) => r.by).join(', ')}`);
      });
      return;
    }
    case 'witness': {
      const f = o._[0]; if (!f) fail('quill witness <file> [proof.qqw]  or  quill witness <file> --sign');
      const bytes = read(f);
      if (o.sign) {
        const me = await loadKey(), w = W.witness(me, bytes, { name: path.basename(f) });
        out(`Signed ${path.basename(f)} with ${me.id} at ${when(w.t)} (this machine's clock)\nSHA-256 ${w.hash}\n→ ${writeNew(o.out || f + W.EXT, w.proof)}\nTo record it on chain, drop the .qqw on Witness at quantaquill.com/sign (the CLI never sends transactions).`); return;
      }
      const pf = o._[1] || (fs.existsSync(f + W.EXT) ? f + W.EXT : null);
      let off = null, proof = null;
      if (pf) { proof = read(pf); try { off = W.checkProof(proof, bytes); } catch (e) { fail(e.message); } out(`${path.basename(pf)}: ${off.dsaOk ? '✓' : '✗'} ML-DSA-65 · ${off.slhOk ? '✓' : '✗'} SLH-DSA · ${off.fileOk ? '✓ photo unchanged' : '✗ not this photo, or it changed'} · key ${off.id} · signed ${when(off.t)} (device clock)`); }
      let s; try { s = await W.witnesses(W.fileHash(bytes), fetch, off && off.fileOk ? proof : null); } catch (e) { fail(e.message); }
      out(`photo ${s.hash}`);
      if (!s.rows.length) { out('no witness record on QuillBook'); if (off && !off.ok) process.exit(1); return; }
      out(`witnessed by ${s.valid} (ML-DSA-65 on chain, checked against each key history)`);
      const lab = { current: '✓ current key', earlier: '✓ earlier key, before a rotation', revoked: '✗ signed after the key was revoked' };
      for (const r of s.rows) out(`  ${r.by} · ${r.status ? lab[r.status] : '✗ matches no key this address published'}${r.keyId ? ' · ' + r.keyId : ''}\n    SLH-DSA ${r.slhOk === true ? '✓ from the .qqw' : r.slhOk === false ? '✗ does not check out' : '· add the .qqw to check'}\n    signed ${when(r.t)} (device clock)${r.ahead ? ' ✗ later than the block' : ''} · on chain ${when(r.time)} · block ${r.block} · ${B.txLink(r.tx)}`);
      return;
    }
    case 'vouches': {
      const a = o._[0]; if (!B.isAddr(a || '')) fail('quill vouches <0x address> [--by]');
      let v; try { v = o.by ? await V.vouchesBy(a) : await V.vouchesFor(a); } catch (e) { fail(e.message); }
      out(o.by ? `vouches written by ${v.addr}` : `vouches for ${v.addr}`);
      if (!v.rows.length) return out('none on QuillBook');
      out(`${v.active} in force (ML-DSA-65, checked against each writer's key history)`);
      const lab = { current: '✓ current key', earlier: '✓ earlier key, before a rotation', revoked: '✗ signed after the key was revoked' };
      for (const x of v.rows) {
        out(`  ${o.by ? 'about ' + x.to : 'by ' + x.by} · ${when(x.time)}`);
        out(`    "${x.text}"`);
        out(`    ${!x.valid ? (x.status ? lab[x.status] : '✗ does not check out') : x.withdrawn ? `withdrawn ${when(x.withdrawn.time)} · ${x.withdrawn.signed ? 'signed by the key' : 'by the wallet only'}` : lab[x.status]}${x.keyId ? ' · ' + x.keyId : ''} · ${B.txLink(x.tx)}`);
      }
      return;
    }
    case 'inbox': {
      const a = o._[0]; if (!B.isAddr(a || '')) fail('quill inbox <the 0x address that published your key> [--sent]');
      const me = await loadKey(), rows = await MS.list(me, a, { sent: !!o.sent });
      if (!rows.length) return out(o.sent ? 'Nothing sent from this address.' : 'No messages to this address yet.');
      for (const m of rows) {
        out(`── ${o.sent ? 'to ' + m.to : 'from ' + m.from} · ${when(m.time)}`);
        if (!m.open) { out('   not sealed to your key'); continue; }
        out(m.text.replace(/^/gm, '   '));
        for (const r of m.receipts || []) out(r.given ? `   · you sent a receipt: ${r.status}` : r.valid ? `   ✓ receipt: ${r.status}, signed by the recipient’s ${r.key} key · ${when(r.time)}` : `   ✗ a receipt that does not check out (${r.status})`);
        if (!o.sent) out(m.signer === 'current' ? '   ✓ signed with the sender’s current key' : m.signer === 'earlier' ? '   ✓ signed with an earlier key of the sender, before they rotated'
          : m.signer === 'revoked' ? `   ✗ signed with a key the sender has revoked (${m.signerId})` : m.hasKey ? `   ✗ signed with a key the sender never published (${m.signerId})` : `   · the sender has no published key (${m.signerId})`);
      }
      return;
    }
    case 'notary': {
      const [f, tx] = o._; if (!f || !/^0x[0-9a-fA-F]{64}$/.test(tx || '')) fail('quill notary <file> <transaction hash>');
      const h = sha256(read(f)), r = await B.byTx(tx);
      if (!r.ok) fail(r.why);
      const n = r.records.find((x) => x.type === 'note' && x.kind === B.KIND.notary);
      if (!n) fail('This transaction is not a Quantaquill notary record.');
      if (n.hash !== h) { out(`✗ no match\n  file  ${h}\n  chain ${n.hash}`); process.exit(1); }
      out(`✓ match: this exact file was recorded ${when(n.time)}, block ${n.block}, by ${n.by}`); return;
    }
    default: fail(`Unknown command "${cmd}". Run: quill help`);
  }
}
if (!process.env.QUILL_NO_MAIN) main(process.argv.slice(2)).catch((e) => fail(e.message || String(e)));
