// Quantum Messages (0.13): write to a 0x address, encrypted to the Quantaquill key it published.
//
// 1. The recipient publishes their key card once (QuillBook Key record, with an ML-DSA-65 proof).
// 2. Quantum Lookup finds that key from their address.
// 3. The message is sealed in this browser with X-Wing (ML-KEM-768 + X25519) and AES-256-GCM, and signed with
//    ML-DSA-65. It is sealed to the recipient and to you, so you can read what you sent.
// 4. Only the ciphertext goes on chain, in a QuillBook Message record. Prepared, simulated, you sign.
// Public: who wrote to whom, when, and the size. Private: the words.
import * as C from './crypto.js';
import * as B from './book.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';

export const MAX_TEXT = 4000;

// pure: seal a message for a recipient key (from B.keyOf / B.readKey) and for yourself
export function sealMessage(me, to, recipientKey, text) {
  const t = String(text || '').trim();
  if (!t) throw new Error('Write a message first.');
  if (t.length > MAX_TEXT) throw new Error(`Messages up to ${MAX_TEXT.toLocaleString('en-US')} characters.`);
  if (!recipientKey?.kemPk) throw new Error('This address has no published key.');
  const env = C.seal(me, [{ kemPk: recipientKey.kemPk }, { kemPk: me.kemPk }], { text: t }, { k: 'qqm1', to: to.toLowerCase() });
  const box = C.unb64u(env);
  if (box.length > B.MAX_BOX) throw new Error('The sealed message is too large. Make it shorter.');
  return box;
}
// Your current key and, after a rotation (0.15), the keys before it. Old messages stay sealed to old keys.
export const myKeys = (me) => [me, ...(me?.old || [])];
// pure: open one Message record with your key, or an earlier one. Returns null if it was not sealed to you.
export function openMessage(me, box) {
  const env = C.b64u(box);
  for (const k of myKeys(me)) {
    try { const o = C.open(k, env); return { text: String(o.payload.text || ''), to: o.meta.to, t: o.meta.t, signer: o.fromPk, signerId: C.signerId(o.fromPk), by: k === me ? 'current' : 'earlier' }; }
    catch (e) { if (/altered/.test(e.message)) return null; }
  }
  return null;
}
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

// Read the messages to (or from) an address and open the ones sealed to your keys.
// For each, checks the ML-DSA key that signed it against the sender's key history: their current key, an earlier
// key used while it was in force, or a key used after it was revoked.
// Receipts (0.17) are attached: on Sent, the receipts the recipient signed; on Inbox, the ones you already gave.
export async function list(me, addr, { sent = false, f = fetch } = {}) {
  const a = addr.toLowerCase(), pad = B.topicAddr(a);
  const [lin, lout] = await Promise.all([B.logs([B.TOPIC.message, pad], f), B.logs([B.TOPIC.message, null, pad], f)]);
  const t = await B.times([...lin, ...lout], f), hist = {}, out = [];
  const historyOf = async (x) => { if (!(x in hist)) hist[x] = await B.historyOf(x, f).catch(() => null); return hist[x]; };
  const side = (ls) => ls.map((l) => ({ l, box: B.logBytes(l.data), from: B.addrOf(l.topics[2]), to: B.addrOf(l.topics[1]), ...B.base(l, t) }));
  const primary = side(sent ? lout : lin), other = side(sent ? lin : lout);
  for (const x of primary.reverse()) {
    if (B.boxKind(x.box) !== 'message') continue;
    const row = { from: x.from, to: x.to, tx: x.tx, block: x.block, time: x.time, boxHash: hx(sha3_256(x.box)) };
    const m = openMessage(me, x.box);
    if (!m) { out.push({ ...row, open: false }); continue; }
    const h = await historyOf(x.from), st = B.signerStatus(h, m.signer, row.block);
    out.push({ ...row, open: true, text: m.text, signerId: m.signerId, signer: st, hasKey: !!h?.current, keyMatch: st === 'current' || st === 'earlier' ? true : h?.current ? false : null, mine: myKeys(me).some((k) => same(m.signer, k.sigPk)), receipts: [] });
  }
  // receipts travel the other way: recipient -> sender
  for (const x of other) {
    if (B.boxKind(x.box) !== 'receipt') continue;
    const r = readReceipt(x.box), m = r && out.find((o) => o.tx === r.tx && o.open);
    if (!m) continue;
    if (sent) { if (x.from !== m.to) continue; m.receipts.push({ ...(await checkReceipt(r, x.from, m.from, m.boxHash, x.block, historyOf)), time: x.time, tx: x.tx }); }
    else if (x.to === m.from) m.receipts.push({ status: r.status, given: true, time: x.time, tx: x.tx });
  }
  return out;
}

// Write: find the recipient's key, seal, prepare and simulate. Then B.send(p) asks your wallet to sign.
export async function prepareMessage(me, to, text, opts = {}) {
  const t = String(to).trim().toLowerCase();
  if (!B.isAddr(t)) throw new Error('Enter the full 0x address you are writing to.');
  const k = await B.keyOf(t, opts.f);
  if (!k) throw new Error('This address has not published a Quantaquill key yet, so nothing can be sealed to it. Ask them to publish their key on the Messages page.');
  if (k.revoked) throw new Error('This address revoked its key, so nothing will be sealed to it. Ask them to publish a new one.');
  const box = sealMessage(me, t, k, text);
  const p = await B.prepare(B.callSend(t, box), opts);
  return { ...p, to: t, key: k, size: box.length };
}
export async function prepareKey(me, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  return { ...(await B.prepare(B.callKey(B.keyPayload(me, from)), { ...opts, from })), owner: from };
}

// ---------- Quantum Key Rotation (0.15) ----------
// Rotate: two QuillBook records, both 0 ETH. First the OLD key signs the new key over (a "QQR1" record), then the
// new key card is published. Each is prepared, simulated, and signed in your wallet.
export async function prepareRotation(oldKey, newKey, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== oldKey.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). A rotation has to start from the key that is published.` : `${B.short(from)} has no key published yet. Publish your key instead; there is nothing to rotate.`);
  if (cur.revoked) throw new Error('That key was revoked, so it can no longer sign over to a new one. Publish the new key on its own.');
  return { ...(await B.prepare(B.callKey(B.rotatePayload(oldKey, newKey.card, from)), { ...opts, from })), owner: from };
}
// ---------- Quantum Backup Key (0.24) ----------
// Record the hash-based backup key (SLH-DSA-128s) of the key this address has published. One 0 ETH record.
export async function prepareBackup(me, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  const w = cur?.history.guard?.pending;
  if (w && w.kind === 'key' && w.id === me.id) throw new Error(`Your key is waiting for Guard’s 3 days and takes effect on ${new Date(w.due).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })} UTC. Add its backup key after that.`);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). A backup key can only be added to your own published key.` : `${B.short(from)} has no key published yet. Publish your key first, then add its backup key.`);
  if (cur.revoked) throw new Error('That key was revoked, so a backup key would not count.');
  if (cur.backup) throw new Error(`This key already has a backup key on chain (${cur.backup.id}). Only the first one counts.`);
  // two records: your ML-DSA key vouches for the backup key, then the backup key signs for itself. Each is
  // prepared and simulated here; send them in this order. A step already on chain is skipped.
  const bid = B.backupKey(me).id, done = (cur.history.endorsed || []).includes(bid);
  const steps = [];
  if (!done) steps.push({ ...(await B.prepare(B.callKey(B.endorsePayload(me, from)), { ...opts, from })), owner: from, step: 'endorse' });
  if (!(cur.history.selfSigned || []).includes(bid)) steps.push({ ...(await B.prepare(B.callKey(B.backupPayload(me, from)), { ...opts, from })), owner: from, step: 'backup' });
  return { steps, owner: from, backupId: bid };
}
// During a rotation: the OLD key's backup key also signs the new key over ("QQR2"), so the change still checks out
// with SLH-DSA alone. Only useful when the old key has a backup key on chain.
export async function prepareBackupRotation(oldKey, newKey, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== oldKey.id) throw new Error('A rotation has to start from the key that is published.');
  if (!cur.backup) throw new Error('The old key has no backup key on chain, so it can’t sign the change with SLH-DSA.');
  if (B.backupKey(oldKey).id !== cur.backup.id) throw new Error('The backup key on chain is not the one this device derives from your old key.');
  return { ...(await B.prepare(B.callKey(B.backupRotatePayload(oldKey, newKey.card, from)), { ...opts, from })), owner: from };
}
// Revoke the key an address has published. With the key in hand the revocation is signed by it; without it
// (lost), it rests on the wallet alone, and says so.
export async function prepareRevoke(keys, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur) throw new Error(`${B.short(from)} has no key published, so there is nothing to revoke.`);
  if (cur.revoked) throw new Error('That key is already revoked.');
  const signer = (keys || []).find((k) => k && k.id === cur.id) || null;
  return { ...(await B.prepare(B.callKey(B.revokePayload(cur.card, from, signer)), { ...opts, from })), owner: from, key: cur, signed: !!signer };
}

// ---------- Quantum Guard (0.25) ----------
// Turn on Guard for the key this address has in force: one 0 ETH record, signed by that key. From then on a new key
// waits 3 days and must prove it holds itself, an old key can't come back, and the key in force can cancel.
export async function prepareGuard(me, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key in force (${cur.id}). Guard can only be turned on by the key in force.` : `${B.short(from)} has no key published yet. Publish your key first, then turn on Guard.`);
  if (cur.revoked) throw new Error('That key was revoked, so it can’t turn on Guard. Publish a new key first.');
  if (cur.history.guard?.on) throw new Error(`Guard is already on for ${B.short(from)}. It stays on.`);
  return { ...(await B.prepare(B.callKey(B.guardPayload(me, from)), { ...opts, from })), owner: from };
}
// The new key proves it holds itself, for this one change (old key in force -> new key). Sent after the new key.
export async function prepareAccept(newKey, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f), g = cur?.history.guard;
  if (!g?.on) throw new Error('Guard is not on for this address, so a new key needs no proof.');
  const p = g.pending;
  if (!p || p.kind !== 'key' || p.id !== newKey.id) throw new Error('This key is not waiting on this address. Publish it first.');
  if (p.accepted) throw new Error('This key already proved it holds itself.');
  if (Date.now() >= p.due) throw new Error('The 3 days are over: the proof had to come within them. Publish the key again.');
  return { ...(await B.prepare(B.callKey(B.acceptPayload(newKey, cur.card, from)), { ...opts, from })), owner: from, due: p.due };
}
// Stop a waiting change. Signed by the key in force (me), or by its backup key (SLH-DSA) with { backup: true }.
export async function prepareCancel(me, { backup = false, ...opts } = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f), g = cur?.history.guard;
  const p = g?.pending;
  if (!p) throw new Error('Nothing is waiting on this address, so there is nothing to cancel.');
  if (p.cancelled) throw new Error('That change is already cancelled.');
  if (!cur || cur.revoked || cur.id !== me.id) throw new Error('Only the key in force can cancel, and this device does not have it.');
  if (backup && (!cur.backup || B.backupKey(me).id !== cur.backup.id)) throw new Error('The key in force has no backup key on chain that this device can sign with.');
  if (Date.now() >= p.due) throw new Error('Too late: the 3 days are over.');
  return { ...(await B.prepare(B.callKey(B.cancelPayload(me, Uint8Array.from(p.of.match(/../g), (x) => parseInt(x, 16)), from, { backup })), { ...opts, from })), owner: from, pending: p };
}

// ---------- Quantum Receipts (0.17) ----------
// Proof it arrived. After opening a message, the recipient can send back a receipt: a QuillBook record from their
// address to the sender, 0 ETH, in the clear:
//   "QQK1" || message transaction (32) || SHA3-256 of the sealed message (32) || status (1) || ML-DSA-65 signature
// status 1 = opened, 2 = agreed. The signature covers the chain, both addresses, the transaction and the exact
// ciphertext, and is checked against the recipient's key history. Sending a receipt is a choice: it makes public
// that you opened (or agreed to) that message, never what it said.
export const RECEIPT = { 1: 'opened', 2: 'agreed' };
const STATUS = { opened: 1, agreed: 2 };
const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhx = (s) => Uint8Array.from(s.replace(/^0x/, '').match(/../g), (h) => parseInt(h, 16));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const KTAG = te.encode('QQK1'), RLEN = 4 + 32 + 32 + 1 + 3309;
const rMsg = (recipient, sender, tx, boxHash, st) => cat(te.encode(`quantaquill.receipt/v1\nchain:${B.CHAIN.id}\nrecipient:${recipient.toLowerCase()}\nsender:${sender.toLowerCase()}\n`), unhx(tx), unhx(boxHash), new Uint8Array([st]));
export function receiptPayload(me, recipient, sender, tx, boxHash, status) {
  const st = STATUS[status]; if (!st) throw new Error('A receipt says opened or agreed.');
  return cat(KTAG, unhx(tx), unhx(boxHash), new Uint8Array([st]), dsa.sign(rMsg(recipient, sender, tx, boxHash, st), me.sigSk));
}
export function readReceipt(box) {
  if (box.length !== RLEN || !KTAG.every((x, i) => box[i] === x) || !RECEIPT[box[68]]) return null;
  return { tx: '0x' + hx(box.subarray(4, 36)), boxHash: hx(box.subarray(36, 68)), st: box[68], status: RECEIPT[box[68]], sig: box.slice(69) };
}
const vfy = (sig, m, pk) => { try { return dsa.verify(sig, m, pk); } catch { return false; } };
// key: how the recipient's signing key stood ('current' | 'earlier' | 'revoked' | null). valid: the receipt names
// this exact message and a key of theirs that was in force signed it.
async function checkReceipt(r, recipient, sender, boxHash, block, historyOf) {
  const h = await historyOf(recipient), m = rMsg(recipient, sender, r.tx, r.boxHash, r.st);
  const k = h ? h.keys.slice().reverse().find((x) => vfy(r.sig, m, x.sigPk)) : null;
  const key = k ? B.signerStatus(h, k.sigPk, block) : null;
  return { status: r.status, key, keyId: k?.id || null, valid: r.boxHash === boxHash && (key === 'current' || key === 'earlier') };
}
// Receipts for one message record from Lookup (a byTx record of type 'message').
export async function receiptsFor(rec, f = fetch) {
  const ls = await B.logs([B.TOPIC.message, B.topicAddr(rec.from), B.topicAddr(rec.to)], f), t = await B.times(ls, f), hist = {}, out = [];
  const historyOf = async (x) => { if (!(x in hist)) hist[x] = await B.historyOf(x, f).catch(() => null); return hist[x]; };
  const boxHash = hx(sha3_256(rec.box));
  for (const l of ls) {
    const r = readReceipt(B.logBytes(l.data));
    if (!r || r.tx !== rec.tx.toLowerCase()) continue;
    out.push({ ...(await checkReceipt(r, rec.to, rec.from, boxHash, parseInt(l.blockNumber, 16), historyOf)), ...B.base(l, t) });
  }
  return out;
}
// Send a receipt for a message in your inbox (a row from list()). Prepared, simulated, then you sign.
export async function prepareReceipt(me, row, status, opts = {}) {
  if (!row?.open) throw new Error('Open the message first.');
  const from = opts.from || (await B.account(opts.eth));
  if (from !== row.to) throw new Error(`This message was sent to ${B.short(row.to)}. Switch your wallet to that address to sign a receipt.`);
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id || cur.revoked) throw new Error('A receipt is signed with the key your address has published. Publish your current key first.');
  if ((row.receipts || []).some((r) => r.given && r.status === status)) throw new Error(`You already sent an “${status}” receipt for this message.`);
  return { ...(await B.prepare(B.callSend(row.from, receiptPayload(me, from, row.from, row.tx, row.boxHash, status)), { ...opts, from })), to: row.from, status };
}
