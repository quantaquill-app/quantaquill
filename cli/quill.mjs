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
import * as R from '../src/release.js';
import * as TS from '../src/timeseal.js';
import * as SE from '../src/security.js';
import * as ST from '../src/status.js';
import * as QA from '../src/agent.js';
import { serveStdio } from '../src/mcp.js';

export const VERSION = '0.32.0';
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
  quill seal <file> [more…] --to <0x…|card> [--to …]
                                   seal for an address that published its key, or a key card;
                                   sealed to you too. Writes <file>.qqf (several files: one .zip inside)
  quill open <file.qqf> [--out f] [--share a.qqg …]
                                   open a sealed file with your key, or with guardian shares
  quill seal … --guardian <0x…|card> (2 or more) [--need N]
                                   Vault Guardians: also opens with N of those guardians' shares
  quill seal … --guardian … --will <days> --owner <0x…>
                                   Quantum Will: guardians may release only after <owner> goes
                                   <days> without a check-in (check in at quantaquill.com/vault)
  quill will <file.qqf>            Quantum Will status: the owner's last check-in, days left
  quill share <file.qqf> --to <0x…|card>
                                   as a guardian, release your share to one person (.qqg)
  quill hash <file>                SHA-256, as used by the Notary
  quill lookup <0x…|hash|tx|file>  Quantum Lookup on Robinhood Chain
  quill history <0x…> [--hash-only] key history: published, rotated, revoked, backup keys, Guard
                                   --hash-only: count only SLH-DSA links, as if ML-DSA were broken
  quill status                     live checks: Robinhood Chain RPC, QuillBook source match, QUILL token
  quill cosigners <file|hash>      who co-signed a file on QuillBook
  quill agreement <file|hash>      agreements for a file: who must sign, who has
  quill vouches <0x…> [--by]       vouches for an address (--by: vouches it wrote)
  quill witness <file> [proof.qqw] witness records of a photo; with the .qqw, SLH-DSA too
  quill witness <file> --sign      sign it now (ML-DSA-65 + SLH-DSA), writes <file>.qqw
  quill release sign <dir | files…> [--project p] [--version v]
                                   sign a software release: writes QUILLSUMS and QUILLSUMS.qqw
  quill release verify [dir] [--key <fingerprint>] [--chain]
                                   check every file against QUILLSUMS and both signatures;
                                   --key pins the signer, --chain also needs the record on chain
  quill security <0x…>             Quantum Security: how quantum-safe you are, 0 to 100 (read-only)
  quill timeseal show "<topic>"     Quantum Seal: every seal on a topic, opened answers and tally
  quill timeseal code <qql1:…>     read an opening code: topic, time and the sealed answer
  quill agent <0x…>               Quantum Agent: the agent an address registered, and its key
  quill agent list                 every registered agent
  quill agent keys <0x…>           Agent Key (0.28): the agent keys an address issued, and their status
  quill receipt sign --agent <0x…> --in <file.json | -> [--hash] [--no-text] [--out f]
                                   sign an answer as your agent. Input JSON: {"question","answer","sources"}.
                                   No transaction. --hash adds SLH-DSA; --no-text keeps only hashes
  quill receipt sign --agent-key <key.qqak.json> --in <file.json | -> [...]
                                   sign with an agent key instead of your own key (issue one on the Agent page).
                                   A locked agent key asks for its passphrase, or reads QUILL_AGENT_PASSPHRASE
  quill receipt verify <receipt.qqr.json>
                                   check a receipt against the agent's key history on chain
  quill inbox <0x…> [--sent]       read your Quantum Messages (and receipts)
  quill notary <file> <tx>         check a file against its notary record
  quill mcp                        Quill MCP: read-only tools for AI assistants (MCP over stdio).
                                   Never loads your key, never signs, never sends a transaction

  Key file: ${KEYFILE} (set QUILL_KEY to use another).
  Passphrase: asked for, or from QUILL_PASSPHRASE.
  Lookup, inbox and mcp read rpc.mainnet.chain.robinhood.com. Nothing else is contacted.`;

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
  const o = { _: [], to: [], guardian: [], share: [], source: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--to') o.to.push(args[++i]); else if (a === '--guardian') o.guardian.push(args[++i]); else if (a === '--need') o.need = +args[++i]; else if (a === '--will') o.will = +args[++i]; else if (a === '--owner') o.owner = args[++i]; else if (a === '--share') o.share.push(args[++i]); else if (a === '--out') o.out = args[++i]; else if (a === '--sent') o.sent = true; else if (a === '--by') o.by = true; else if (a === '--sign') o.sign = true;
    else if (a === '--project') o.project = args[++i]; else if (a === '--version') o.ver = args[++i]; else if (a === '--key') o.key = args[++i];
    else if (a === '--sums') o.sums = args[++i]; else if (a === '--chain') o.chain = true; else if (a === '--hash-only') o.hashOnly = true;
    else if (a === '--agent') o.agent = args[++i]; else if (a === '--in') o.in = args[++i]; else if (a === '--hash') o.hash = true; else if (a === '--no-text') o.noText = true; else if (a === '--source') o.source.push(args[++i]); else if (a === '--agent-key') o.agentKey = args[++i]; else o._.push(a);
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
    if (k && !k.revoked) out(k.backup ? `backup   ${k.backup.id} (SLH-DSA) · ${when(k.backup.time)}` : 'backup   none (the key rests on ML-DSA alone)');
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


// ---------- releases (0.21) ----------
const hashFile = (f) => new Promise((ok, no) => { const h = createHash('sha256'); fs.createReadStream(f).on('data', (d) => h.update(d)).on('end', () => ok(h.digest('hex'))).on('error', no); });
const skip = (n) => n === R.SUMS || n === R.PROOF || n === R.SUMS_TXT || n.startsWith('.');
function walk(dir, base = dir, acc = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, base, acc); else if (e.isFile()) acc.push({ file: p, name: path.relative(base, p).split(path.sep).join('/') });
  }
  return acc;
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
      const fl = o._; if (!fl.length) fail('quill seal <file> [more files…] --to <0x…|card>');
      if (!o.to.length && !o.guardian.length) fail('Who is it for? Add --to <0x address or key card>.');
      const rs = []; for (const x of o.to) rs.push(await recipient(x));
      const me = await loadKey();
      const files = fl.map((f) => ({ name: path.basename(f), bytes: read(f) }));
      let guardians = null;
      if (o.guardian.length) { const gs = []; for (const x of o.guardian) gs.push(await recipient(x)); guardians = { need: o.need || 2, keys: gs }; }
      if (o.will !== undefined || o.owner) { if (!guardians) fail('Quantum Will needs guardians: add --guardian (2 or more).'); if (!o.owner || !B.isAddr(o.owner)) fail('Quantum Will: add --owner <your 0x address>, the wallet you will check in from.'); guardians.will = { addr: o.owner, days: o.will || 90 }; }
      let sealed; try { sealed = F.sealFiles(me, [...rs, { kemPk: me.kemPk }], files, { name: `${files.length} files`, hash: true, guardians }); } catch (e) { fail(e.message); }
      const dest = o.out || (files.length > 1 ? `${files.length}-files.zip` : fl[0]) + F.EXT;
      out(`Sealed ${files.length > 1 ? files.length + ' files ' : ''}for ${rs.length ? rs.length + ' key' + (rs.length > 1 ? 's' : '') + ' and ' : ''}you${guardians ? `, with Vault Guardians: ${guardians.need} of ${guardians.keys.length}${guardians.will ? `, Quantum Will: ${guardians.will.days} days without a check-in from ${guardians.will.addr}` : ''}` : ''}\n→ ${writeNew(dest, sealed)}`); return;
    }
    case 'open': {
      const f = o._[0], me = await loadKey();
      let r; try { r = F.openFile(me, read(f), { shares: o.share.length ? o.share.map((x) => F.readRelease(me, fs.readFileSync(x, 'utf8'), F.inspectFile(read(f))).share) : null }); } catch (e) { fail(e.message + (e.code === 'guardians' ? (e.guardian >= 0 ? '\nRelease your share: quill share <file.qqf> --to <0x…|card>' : '\nAdd the shares released to you: --share a.qqg --share b.qqg') : '')); }
      const dest = o.out || path.join(path.dirname(f), F.safeName(r.meta.name));
      out(`✓ signature checked${r.hashSigned ? ' (ML-DSA-65 + SLH-DSA)' : ' (ML-DSA-65)'} · signer ${C.signerId(r.fromPk)}${r.fromPk.length === me.sigPk.length && r.fromPk.every((x, i) => x === me.sigPk[i]) ? ' (you)' : ''}\n→ ${writeNew(dest, r.data)}${r.meta.files > 1 ? `  (${r.meta.files} files inside, a plain .zip)` : ''}`); return;
    }
    case 'share': {
      const f = o._[0]; if (!f || o.to.length !== 1) fail('quill share <file.qqf> --to <0x…|card>   (one person)');
      const to = await recipient(o.to[0]), me = await loadKey();
      const info = F.inspectFile(read(f)); let will = null;
      if (info.guard?.will) { try { will = F.willStatus(info, await B.lastCheckin(info.guard.will.a)); } catch (e) { fail('Could not read the owner\'s check-ins: ' + e.message); } }
      let r; try { r = F.releaseShare(me, read(f), to, { will }); } catch (e) { fail(e.message); }
      const dest = o.out || `${f.replace(/\.qqf$/i, '')}.share-${r.index + 1}${F.GEXT}`;
      out(`Guardian ${r.index + 1} of ${r.info.guard.n}: share released, sealed to ${to.id}\n→ ${writeNew(dest, new TextEncoder().encode(r.text))}`); return;
    }
    case 'will': {
      const f = o._[0]; let info; try { info = F.inspectFile(read(f)); } catch (e) { fail(e.message); }
      if (!info.guard?.will) fail('This sealed file has no Quantum Will.');
      let w; try { w = F.willStatus(info, await B.lastCheckin(info.guard.will.a)); } catch (e) { fail('Could not read the owner\'s check-ins: ' + e.message); }
      out(`Quantum Will · file ${info.fileId} · guardians ${info.guard.k} of ${info.guard.n}${info.signed ? '' : ' · ✗ SIGNATURE DOES NOT CHECK OUT'}\nowner ${w.addr} · limit ${w.days} days\n${w.checkedIn ? `last check-in ${when(w.lastTime)}` : `no check-in since it was sealed ${when(w.from)}`}\n${w.quietDays} of ${w.days} days without a check-in · ${w.due ? 'guardians may release now' : `guardians can release in ${w.leftDays} day${w.leftDays === 1 ? '' : 's'}`}`); return;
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
      let h; try { h = await B.historyOf(a, fetch, { hashOnly: !!o.hashOnly }); } catch (e) { fail(e.message); }
      out(a.toLowerCase() + (o.hashOnly ? '  (hash signatures only: as if ML-DSA were broken)' : ''));
      if (!h.keys.length) return out('no Quantaquill key published');
      const how = (k) => k.linked !== 'linked' ? '' : k.links.dsa && k.links.slh ? ' (ML-DSA + backup key)' : k.links.slh ? ' (backup key, SLH-DSA)' : ' (ML-DSA)';
      h.keys.forEach((k, i) => {
        out(`${String(i + 1).padStart(2)}. ${k.id} · ${linkWord[k.linked]}${how(k)}${k === h.current && !k.revoked ? ' · CURRENT' : ''}`);
        out(`    published ${when(k.time)} · block ${k.block} · ${B.txLink(k.tx)}`);
        out(k.backup ? `    backup key ${k.backup.id} (SLH-DSA) · ${when(k.backup.time)} · ${B.txLink(k.backup.tx)}` : '    no backup key');
        if (k.revoked) out(`    revoked ${when(k.revoked.time)} · ${k.revoked.signed ? 'signed by the key' : 'by the wallet only'} · ${B.txLink(k.revoked.tx)}`);
      });
      if (h.invalid) out(`(${h.invalid} record${h.invalid > 1 ? 's' : ''} that did not check out, ignored)`);
      if (h.backupsIgnored) out(`(${h.backupsIgnored} backup record${h.backupsIgnored > 1 ? 's' : ''} not counted: incomplete, too late, or not the first)`);
      // 0.25 Quantum Guard
      const g = h.guard;
      if (!g.on) return out('Quantum Guard: off (key changes count at once)');
      out(`Quantum Guard: on since ${when(g.since.time)} · ${B.txLink(g.since.tx)}`);
      const p = g.pending;
      if (p) out(`  waiting: ${p.kind === 'key' ? 'new key ' + p.id : 'revoke by the wallet'} · counts ${when(p.due)}${p.cancelled ? ' · CANCELLED' : p.kind === 'key' ? (p.accepted ? ' · proved itself' : ' · not proved yet') : ''} · ${B.txLink(p.tx)}`);
      const why = { cancelled: 'cancelled by the key in force', unproven: 'new key never proved itself in 3 days', reused: 'an old key can’t come back', busy: 'another change was waiting' };
      for (const x of g.blocked) out(`  did not count: ${x.kind === 'key' ? 'key ' + x.id : 'revoke'} · ${why[x.why]} · ${when(x.time)} · ${B.txLink(x.tx)}`);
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
    case 'release': {
      const sub = o._[0];
      if (sub === 'sign') {
        const args = o._.slice(1); if (!args.length) fail('quill release sign <dir | files…> [--project p] [--version v]');
        let list = [];
        for (const a of args) {
          if (!fs.existsSync(a)) fail(`No such file or folder: ${a}`);
          if (fs.statSync(a).isDirectory()) list.push(...walk(a)); else list.push({ file: a, name: path.basename(a) });
        }
        if (!list.length) fail('No files to sign.');
        const dir = o.out || (args.length === 1 && fs.statSync(args[0]).isDirectory() ? args[0] : '.');
        for (const f of [R.SUMS, R.PROOF]) if (fs.existsSync(path.join(dir, f))) fail(`${path.join(dir, f)} already exists. Move it away first.`);
        const entries = [];
        for (const x of list) entries.push({ name: x.name, hash: await hashFile(x.file) });
        let r; const me = await loadKey();
        try { r = R.signRelease(me, entries, { project: o.project, version: o.ver }); } catch (e) { fail(e.message); }
        writeNew(path.join(dir, R.SUMS), r.sums); writeNew(path.join(dir, R.PROOF), r.proof);
        out(`Signed ${r.files.length} file${r.files.length > 1 ? 's' : ''} with ${me.id} at ${when(r.t)} (this machine's clock)`);
        out(`→ ${path.join(dir, R.SUMS)}\n→ ${path.join(dir, R.PROOF)}`);
        out(`Publish both next to the files. Anyone checks them with: quill release verify --key ${me.id}`);
        out('To record it on chain, drop QUILLSUMS.qqw on Quantum Release at quantaquill.com/sign (the CLI never sends transactions).');
        return;
      }
      if (sub === 'verify') {
        const dir = o._[1] || '.', sf = o.sums || (fs.existsSync(path.join(dir, R.SUMS)) || !fs.existsSync(path.join(dir, R.SUMS_TXT)) ? path.join(dir, R.SUMS) : path.join(dir, R.SUMS_TXT)), pf = path.join(path.dirname(sf), R.PROOF);
        if (!fs.existsSync(sf)) fail(`No ${R.SUMS} at ${sf}.`); if (!fs.existsSync(pf)) fail(`No ${R.PROOF} next to ${sf}.`);
        const sums = read(sf), proof = read(pf); let m;
        try { m = R.parseSums(sums); } catch (e) { fail(e.message); }
        const have = {}, base = path.dirname(sf);
        for (const f of m.files) { const p = path.join(base, ...f.name.split('/')); if (fs.existsSync(p) && fs.statSync(p).isFile()) have[f.name] = await hashFile(p); }
        let c; try { c = R.checkRelease(sums, proof, have, { key: o.key }); } catch (e) { fail(e.message); }
        out(`${[c.project, c.version].filter(Boolean).join(' ') || 'release'} · ${m.files.length} file${m.files.length > 1 ? 's' : ''} · signed ${when(c.t)} (signer's clock)`);
        out(`${c.dsaOk ? '✓' : '✗'} ML-DSA-65 · ${c.slhOk ? '✓' : '✗'} SLH-DSA · ${c.proofOk ? '✓ proof is for this QUILLSUMS' : '✗ proof is not for this QUILLSUMS'}`);
        out(c.keyOk === true ? `✓ key ${c.id} (the key you pinned)` : c.keyOk === false ? `✗ key ${c.id}, not the key you pinned (${String(o.key).toUpperCase()})` : `· key ${c.id} · no key pinned: add --key <fingerprint> to require this signer`);
        for (const f of c.files) out(`${f.state === 'ok' ? '✓' : '✗'} ${f.name} · ${f.state === 'ok' ? 'unchanged' : f.state}`);
        const listed = new Set(m.files.map((f) => f.name));
        if (!o.sums || o._[1]) for (const x of walk(base)) if (!listed.has(x.name)) out(`· ${x.name} · not in the release`);
        let okAll = c.ok;
        if (o.chain) {
          let s; try { s = await R.releaseRecords(sums, proof); } catch (e) { fail(e.message); }
          if (s.recorded) out(`✓ recorded on Robinhood Chain by ${s.by.join(', ')} · ${B.txLink(s.rows.find((r) => r.valid && r.keyId === c.id).tx)}`);
          else { out('✗ not recorded on chain with this key and signing'); okAll = false; }
        }
        out(okAll ? 'Release checks out.' : 'Release does NOT check out.');
        if (!okAll) process.exit(1);
        return;
      }
      return fail('quill release sign <dir | files…>  or  quill release verify [dir]');
    }
    case 'status': {
      const rs = await ST.chainChecks({ clock: () => performance.now() });
      for (const c of rs) out(`${c.state === 'ok' ? '✓' : c.state === 'warn' ? '!' : '✗'} ${c.label}\n  ${c.detail}`);
      for (const c of ST.selfTest({ clock: () => performance.now() })) out(`${c.state === 'ok' ? '✓' : '✗'} ${c.label} on this machine\n  ${c.detail} · ${c.ms} ms`);
      out('Checked now. There is no history: Quantaquill has no server.');
      return;
    }
    case 'security': {
      const a = o._[0]; if (a && !B.isAddr(a)) fail('quill security <0x address>');
      // the key file stays locked: without the passphrase its fingerprint is unknown, so it is not compared
      const hasKey = fs.existsSync(KEYFILE), mineId = null;
      let w = null; if (a) { try { w = await SE.walletFacts(a); } catch (e) { fail(e.message); } }
      const r = SE.score({ wallet: w, device: { cli: true, hasKey }, mineId });
      out(`Quantum Security ${r.score}/100 · ${r.band}${r.partial ? ' · partial' : ''} · ${r.got} of ${r.max} points${w ? ' · ' + w.addr : ''}`);
      const G = { wallet: 'Your wallet', key: 'Your Quantaquill key', device: 'This machine' };
      for (const g of Object.keys(G)) {
        out(`\n${G[g]}`);
        for (const c of r.checks.filter((x) => x.group === g)) {
          out(`  ${c.state === 'ok' ? '✓' : c.state === 'na' ? '·' : '✗'} ${c.label} · ${c.state === 'na' ? 'not counted' : c.got + '/' + c.max}`);
          out(`    ${c.detail}`); if (c.fix && c.state !== 'ok' && c.state !== 'na') out(`    → ${c.fix}`);
        }
      }
      if (!a) out('\nAdd a wallet address for the full score: quill security <0x…>');
      out('\nA checklist, not a guarantee. Nothing was signed or sent.');
      return;
    }
    case 'timeseal': {
      const sub = o._[0];
      if (sub === 'code') {
        let s; try { s = TS.readCode(o._[1] || ''); } catch (e) { fail(e.message); }
        out(`topic       ${s.topic}\nopens       ${when(s.opens)}${s.opens > Date.now() ? ' (not yet: opening it now shows it early, and it is not counted)' : ''}\nanswer      ${s.text}\ncommitment  ${s.commitment}\ntopic addr  ${TS.topicAddress(s.topic)}`);
        out('To open it on chain, paste the code in Quantum Seal at quantaquill.com/sign (the CLI never sends transactions).');
        return;
      }
      if (sub === 'show') {
        const topic = o._.slice(1).join(' '); if (!topic.trim()) fail('quill timeseal show "<topic>"');
        let r; try { r = await TS.sealsFor(topic); } catch (e) { fail(e.message); }
        out(`topic "${r.topic}" · ${r.address}`);
        if (!r.seals.length) return out('no seals on QuillBook (topics match exactly, character for character)');
        const hold = r.seals.filter((x) => x.mode === 'holder').length;
        out(`${r.counted} counted · ${r.opened} opened · ${r.waiting} still sealed${r.early ? ` · ${r.early} opened early` : ''}${hold ? ` · ${hold} holder seal${hold > 1 ? 's' : ''} not checked here (ZK pass: check on quantaquill.com/sign)` : ''}`);
        const t = Object.entries(r.tally).sort((a, b) => b[1] - a[1]);
        if (t.length) { out('opened answers:'); for (const [k, n] of t) out(`  ${n} × ${k}`); }
        const lab = { current: '✓ current key', earlier: '✓ earlier key, before a rotation', revoked: '✗ signed after the key was revoked' };
        for (const x of r.seals) {
          const who = x.mode === 'signed' ? `${x.by} · ${x.valid ? lab[x.status] + ' · ' + x.keyId : x.status ? lab[x.status] : '✗ signature does not check out'}` : `holder seal sent by ${x.by} · ZK pass not checked here`;
          out(`  ${!x.opened ? `sealed until ${when(x.opens)}` : `${x.opened.early ? 'opened early' : 'opened'}: "${x.opened.text}"`}${x.counted ? ' · counted' : ''}`);
          out(`    ${who} · sealed ${when(x.time)} · ${B.txLink(x.tx)}`);
        }
        return;
      }
      return fail('quill timeseal show "<topic>"  or  quill timeseal code <qql1:…>');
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
    case 'agent': case 'agents': {
      const lab = (a) => `${a.profile.name}${a.retired ? ' · RETIRED ' + when(a.retired.time) : ''}`;
      if (o._[0] === 'list' || cmd === 'agents') {
        let all; try { all = await QA.agents(); } catch (e) { fail(e.message); }
        if (!all.length) return out('no agents registered on QuillBook yet');
        for (const a of all) out(`${a.owner}  ${lab(a)}${a.profile.url ? '\n  ' + a.profile.url : ''}`);
        return;
      }
      if (o._[0] === 'keys') {
        const a = o._[1]; if (!B.isAddr(a || '')) fail('quill agent keys <0x address>');
        let ks; try { ks = await QA.agentKeysOf(a); } catch (e) { fail(e.message); }
        if (!ks.length) return out(`${a.toLowerCase()}\nno agent keys issued (Agent Key, 0.28)`);
        out(a.toLowerCase());
        for (const k of ks) out(`${k.id}  ${k.status.toUpperCase()}\n  issued ${when(k.since.time)} by key ${k.signedBy} · expires ${when(k.expires)}${k.revoked ? ` · revoked for receipts from ${when(k.revoked.from)}` : ''}${k.status === 'owner key revoked' ? ` · owner key revoked ${when(k.end)}` : ''}\n  ${B.txLink(k.since.tx)}`);
        return;
      }
      const a = o._[0]; if (!B.isAddr(a || '')) fail('quill agent <0x address>  or  quill agent list  or  quill agent keys <0x address>');
      let g; try { g = await QA.agentOf(a); } catch (e) { fail(e.message); }
      if (!g) return out(`${a.toLowerCase()}\nno agent registered (Quantum Agent, 0.27)`);
      out(`${g.owner}\nagent    ${lab(g)}`);
      if (g.profile.url) out(`link     ${g.profile.url}`);
      if (g.profile.about) out(`does     ${g.profile.about}`);
      out(`key      ${g.key ? g.key.id + (g.key.revoked ? ' · REVOKED' : '') : 'none in force'} · profile signed by ${g.signedBy}`);
      out(`since    ${when(g.since.time)} · updated ${when(g.updated.time)} · ${B.txLink(g.updated.tx)}`);
      return;
    }
    case 'receipt': {
      if (o._[0] === 'sign') {
        let ak = null;
        if (o.agentKey) {
          const txt = Buffer.from(read(o.agentKey)).toString('utf8');
          let info; try { info = QA.readAgentKeyFile(txt); } catch (e) { fail(e.message); }
          const pass = info.locked ? process.env.QUILL_AGENT_PASSPHRASE || (await ask('Agent key passphrase: ', true)) : '';
          try { ak = await QA.loadAgentKey(txt, pass); } catch (e) { fail(e.message); }
          if (o.agent && o.agent.toLowerCase() !== ak.owner) fail(`This agent key was issued by ${ak.owner}, not ${o.agent}.`);
          o.agent = ak.owner;
          if (ak.expires && ak.expires <= Date.now()) fail(`This agent key expired ${when(ak.expires)}. Issue a new one on the Agent page.`);
        }
        if (!B.isAddr(o.agent || '')) fail('quill receipt sign --agent <0x address that published your key> --in <file.json | ->  or  --agent-key <key.qqak.json>');
        if (!o.in) fail('Add --in <file.json> (or --in - to read JSON from stdin): {"question":"…","answer":"…","sources":["…"]}');
        const raw = o.in === '-' ? fs.readFileSync(0, 'utf8') : Buffer.from(read(o.in)).toString('utf8');
        let x; try { x = JSON.parse(raw); } catch { fail('The input is not valid JSON.'); }
        const me = ak || (await loadKey());
        let r; try { r = QA.signReceipt(me, { agent: o.agent, question: x.question, answer: x.answer, sources: [...(x.sources || []), ...o.source], hash: !!o.hash, keepText: !o.noText }); } catch (e) { fail(e.message); }
        const txt = JSON.stringify(r, null, 2);
        if (o.out) { process.stderr.write(`Signed with ${me.id}${o.hash ? ' (ML-DSA-65 + SLH-DSA)' : ' (ML-DSA-65)'}\n`); out(`→ ${writeNew(o.out, Buffer.from(txt + '\n'))}`); } else out(txt);
        return;
      }
      if (o._[0] === 'verify' || o._[0] === 'check') {
        const f = o._[1]; if (!f) fail('quill receipt verify <receipt.qqr.json>');
        let c; try { c = await QA.checkReceipt(Buffer.from(read(f)).toString('utf8')); } catch (e) { fail(e.message); }
        const m = (v, s) => out(`${v === null ? '·' : v ? '✓' : '✗'} ${s}`);
        out(`agent    ${c.agent}${c.profile ? ' · ' + c.profile.profile.name + (c.profile.retired ? ' (retired)' : '') : ' · not registered'}`);
        out(`time     ${when(c.t)} (the agent's own clock)`);
        m(c.dsaOk, `ML-DSA-65 signature${c.keyId ? ' · key ' + c.keyId : ''}`);
        m(c.dsaOk ? c.status === 'current' || c.status === 'earlier' || c.status === 'agent key' : false, c.status === 'current' ? 'key in force now' : c.status === 'earlier' ? 'an earlier key of this address, in force at that time' : c.status === 'agent key' ? `an agent key this address issued (with ${c.agentKey.signedBy}), in force at that time` : c.status === 'before' ? 'key published after this time' : c.status === 'revoked' ? 'key revoked before this time' : c.status === 'agent key expired' ? 'agent key expired before this time' : c.status === 'agent key revoked' ? 'agent key revoked for this time' : c.status === 'owner key revoked' ? 'the owner key that issued this agent key was revoked before this time' : 'not a key this address published');
        if (c.slhOk !== null) m(c.slhOk, 'SLH-DSA signature (hash-based)');
        m(c.questionOk, c.questionOk === null ? 'question not included (hash only)' : 'question matches its hash');
        m(c.answerOk, c.answerOk === null ? 'answer not included (hash only)' : 'answer matches its hash');
        if (c.sources.length) out('sources\n' + c.sources.map((s) => '  ' + s).join('\n'));
        out(c.ok ? `✓ valid: ${QA.why(c)}` : `✗ not valid: ${QA.why(c)}`);
        if (!c.ok) process.exit(1); return;
      }
      return fail('quill receipt sign --agent <0x…> --in <file.json>  or  quill receipt verify <receipt.qqr.json>');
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
    case 'mcp': { serveStdio({ version: VERSION }); return; } // 0.26: read-only; the key file is never opened
    default: fail(`Unknown command "${cmd}". Run: quill help`);
  }
}
if (!process.env.QUILL_NO_MAIN) main(process.argv.slice(2)).catch((e) => fail(e.message || String(e)));
