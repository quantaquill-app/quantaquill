// Quantum Agent (0.27): a quantum-safe identity for an AI agent, and signed receipts for what it answers.
//
// 1. Register. One QuillBook record, 0 ETH, sent to the agent registry address (the last 20 bytes of
//    keccak256("quantaquill.agent/v1")), from the address that published the agent's key:
//      profile  "QQI1" || 0x01 || length (u16, big-endian) || profile JSON (UTF-8) || ML-DSA-65 signature
//      retire   "QQI1" || 0x00 || ML-DSA-65 signature
//    Profile JSON: {"v":1,"name":…,"url":…,"about":…}. The signature covers the chain, the owner address and
//    SHA3-256 of the JSON bytes, and is checked against the owner's key history (0.15). The newest profile that
//    checks out is the one that counts; a later retire marks the agent retired.
// 2. Receipts. The agent signs each answer with its key, on its own machine, with no transaction:
//      quantaquill.agent-receipt/v1\nchain:4663\nagent:<address>\nt:<ms>\nquestion:<sha3 hex>\nanswer:<sha3 hex>\nsources:<sha3 hex>\n
//    signed with ML-DSA-65 (FIPS 204), and optionally also with SLH-DSA-SHA2-128f (FIPS 205, hash-based). The receipt
//    is a small JSON file. The question and answer text may be left out (only their hashes are signed), so a receipt
//    can be shown without showing what was asked.
// 3. Checking a receipt reads the agent's key history from the chain: the key that signed it must be one this address
//    published, in force at the receipt's time (published before it, not revoked before it).
// 4. Agent keys (0.28). The owner's key signs over a separate key just for the agent, so the agent never holds the
//    owner's key. One record to the registry:
//      key      "QQI1" || 0x02 || expires (u32, unix seconds) || ML-DSA-65 public key (1952) || SLH-DSA public key (32)
//               || owner signature (ML-DSA-65) || proof signature by the agent key itself (ML-DSA-65)
//      revoke   "QQI1" || 0x03 || SHA3-256(agent public keys) (32) || from (u32, unix seconds) || owner signature
//    An agent key counts from its block time until the first of: its expiry (at most 366 days after the block), the
//    time a revoke names (never later than the revoke's block), or the revocation of the owner key that signed it.
//    A receipt signed by an agent key checks out only if its time falls inside that window.
// What a receipt proves: this agent's key signed this answer to this question, citing these sources. The time is the
//    agent's own clock; notarize the receipt file (0.12) to prove it existed by a block time. It does not prove that
//    the answer is true.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import * as B from './book.js';
import * as C from './crypto.js';
import { b64u, unb64u } from './crypto.js';

const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQI1'), SIG = 3309, SIG2 = 17088, PK = 1952, HPK = 32;
export const AK_MAX_DAYS = 366, AK_EXT = '.qqak.json', AK_FORMAT = 'quill-agent-key/1';
export const REGISTRY = '0x' + hx(keccak_256(te.encode('quantaquill.agent/v1'))).slice(-40);
export const LIMIT = { name: 60, url: 200, about: 280, question: 8000, answer: 16000, source: 300, sources: 20 };
export const EXT = '.qqr.json';
export const FORMAT = 'quill-receipt/1';

const clean = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').trim();
const bytes = (s) => te.encode(s).length;
const vfy = (alg, sig, m, pk) => { try { return alg.verify(sig, m, pk); } catch { return false; } };
const counts = (s) => s === 'current' || s === 'earlier';

// ---------- profile (pure) ----------
export function normProfile(p = {}) {
  const name = clean(p.name).replace(/\s+/g, ' '), url = clean(p.url), about = clean(p.about);
  if (!name) throw new Error('Give the agent a name.');
  if (bytes(name) > LIMIT.name) throw new Error(`A name is up to ${LIMIT.name} bytes.`);
  if (url && (!/^https:\/\/[^\s/$.?#][^\s]*$/i.test(url) || bytes(url) > LIMIT.url)) throw new Error(`A link starts with https:// and is up to ${LIMIT.url} bytes.`);
  if (bytes(about) > LIMIT.about) throw new Error(`What it does is up to ${LIMIT.about} bytes. This is ${bytes(about)}.`);
  return { v: 1, name, url, about };
}
const pjson = (p) => te.encode(JSON.stringify({ v: 1, name: p.name, url: p.url, about: p.about }));
const pmsg = (owner, j) => cat(te.encode(`quantaquill.agent/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\n`), sha3_256(j));
const rmsg = (owner) => te.encode(`quantaquill.agent-retire/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\n`);

export function profilePayload(me, owner, profile) {
  const j = pjson(normProfile(profile));
  return cat(TAG, Uint8Array.of(1, j.length >> 8, j.length & 255), j, dsa.sign(pmsg(owner, j), me.sigSk));
}
export const retirePayload = (me, owner) => cat(TAG, Uint8Array.of(0), dsa.sign(rmsg(owner), me.sigSk));

// Reads a registry box. Returns { kind: 'profile', profile, json, sig } or { kind: 'retire', sig }, or null.
export function readAgent(box) {
  if (!(box instanceof Uint8Array) || box.length < 5 || !TAG.every((x, i) => box[i] === x)) return null;
  if (box[4] === 0) return box.length === 5 + SIG ? { kind: 'retire', sig: box.slice(5) } : null;
  if (box[4] === 2) {
    if (box.length !== 9 + PK + HPK + 2 * SIG) return null;
    const exp = ((box[5] << 24) >>> 0) + (box[6] << 16) + (box[7] << 8) + box[8], o = 9;
    const sigPk = box.slice(o, o + PK), hashPk = box.slice(o + PK, o + PK + HPK);
    return { kind: 'key', expires: exp, sigPk, hashPk, hash: akHash(sigPk, hashPk), sig: box.slice(o + PK + HPK, o + PK + HPK + SIG), pop: box.slice(o + PK + HPK + SIG) };
  }
  if (box[4] === 3) {
    if (box.length !== 5 + 32 + 4 + SIG) return null;
    const from = ((box[37] << 24) >>> 0) + (box[38] << 16) + (box[39] << 8) + box[40];
    return { kind: 'unkey', hash: box.slice(5, 37), from, sig: box.slice(41) };
  }
  if (box[4] !== 1 || box.length < 7) return null;
  const n = (box[5] << 8) | box[6];
  if (box.length !== 7 + n + SIG) return null;
  const json = box.slice(7, 7 + n);
  let p; try { p = JSON.parse(td.decode(json)); } catch { return null; }
  let norm; try { norm = normProfile(p); } catch { return null; }
  if (p.v !== 1 || hx(pjson(norm)) !== hx(json)) return null; // only the exact form this code writes
  return { kind: 'profile', profile: norm, json, sig: box.slice(7 + n) };
}

// ---------- agent keys (pure) ----------
const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
export const akHash = (sigPk, hashPk) => sha3_256(cat(sigPk, hashPk));
export const agentKeyId = (sigPk, hashPk) => 'A-' + hx(akHash(sigPk, hashPk)).slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
const kmsg = (owner, exp, h) => cat(te.encode(`quantaquill.agent-key/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nexpires:${exp}\n`), h);
const umsg = (owner, from, h) => cat(te.encode(`quantaquill.agent-key-revoke/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nfrom:${from}\n`), h);
// A fresh agent key: its own random seed, nothing shared with the owner's key.
export function newAgentKey(seed = C.newSeed()) { const k = C.identity(seed); return { seed, sigPk: k.sigPk, sigSk: k.sigSk, hashPk: k.hashPk, hashSk: k.hashSk, id: agentKeyId(k.sigPk, k.hashPk) }; }
export function agentKeyPayload(me, owner, ak, expires) {
  if (!Number.isInteger(expires) || expires <= 0 || expires > 0xffffffff) throw new Error('The expiry is not valid.');
  const m = kmsg(owner, expires, akHash(ak.sigPk, ak.hashPk));
  return cat(TAG, Uint8Array.of(2), u32(expires), ak.sigPk, ak.hashPk, dsa.sign(m, me.sigSk), dsa.sign(m, ak.sigSk));
}
export function agentRevokePayload(me, owner, hash, from) {
  const h = typeof hash === 'string' ? Uint8Array.from(hash.match(/../g).map((x) => parseInt(x, 16))) : hash;
  if (h.length !== 32) throw new Error('That is not an agent key.');
  if (!Number.isInteger(from) || from <= 0 || from > 0xffffffff) throw new Error('The time is not valid.');
  return cat(TAG, Uint8Array.of(3), h, u32(from), dsa.sign(umsg(owner, from, h), me.sigSk));
}
// The agent key file, kept on the agent's machine. With a passphrase, the seed is locked with scrypt + AES-256-GCM.
export async function agentKeyFile(ak, owner, expires, pass = '') {
  const f = { v: AK_FORMAT, chain: B.CHAIN.id, owner: owner.toLowerCase(), id: ak.id, expires: new Date(expires * 1000).toISOString() };
  if (pass) f.locked = await C.lockSeed(ak.seed, pass); else f.seed = b64u(ak.seed);
  return JSON.stringify(f, null, 2) + '\n';
}
export function readAgentKeyFile(text) {
  let f; try { f = typeof text === 'string' ? JSON.parse(text) : text; } catch { throw new Error('This is not an agent key file.'); }
  if (!f || f.v !== AK_FORMAT || f.chain !== B.CHAIN.id || !B.isAddr(f.owner || '')) throw new Error('This is not a Quantaquill agent key file.');
  return { file: f, locked: !!f.locked };
}
export async function loadAgentKey(text, pass = '') {
  const { file: f } = readAgentKeyFile(text);
  let seed;
  if (f.locked) { if (!pass) throw new Error('This agent key is locked. Give its passphrase.'); seed = await C.unlockSeed(f.locked, pass); }
  else { try { seed = unb64u(f.seed || ''); } catch { seed = null; } }
  if (!seed || seed.length !== 32) throw new Error('The agent key file is damaged.');
  const ak = newAgentKey(seed);
  if (ak.id !== f.id) throw new Error('The agent key file is damaged.');
  return { ...ak, owner: f.owner, expires: Date.parse(f.expires) || null };
}

// ---------- registry (network) ----------
// Every registry record, checked against its owner's key history. Returns agents keyed by owner, oldest first.
async function check(ls, f, now = Date.now()) {
  const t = await B.times(ls, f), hist = {}, out = {};
  const histOf = async (a) => { if (!(a in hist)) hist[a] = await B.historyOf(a, f).catch(() => null); return hist[a]; };
  const entry = (owner, hs) => (out[owner] ||= { owner, profile: null, since: null, updated: null, retired: null, records: 0, keys: [], key: hs?.current ? { id: hs.current.id, revoked: !!hs.current.revoked } : null });
  for (const l of ls) {
    const r = readAgent(B.logBytes(l.data)); if (!r) continue;
    const owner = B.addrOf(l.topics[2]), at = B.base(l, t), hs = await histOf(owner);
    const m = r.kind === 'profile' ? pmsg(owner, r.json) : r.kind === 'retire' ? rmsg(owner) : r.kind === 'key' ? kmsg(owner, r.expires, r.hash) : umsg(owner, r.from, r.hash);
    const k = hs ? hs.keys.slice().reverse().find((x) => vfy(dsa, r.sig, m, x.sigPk)) : null;
    const status = k ? B.signerStatus(hs, k.sigPk, at.block) : null;
    if (!counts(status)) continue;
    const a = entry(owner, hs);
    if (r.kind === 'key') {
      const exp = r.expires * 1000;
      if (!vfy(dsa, r.pop, m, r.sigPk) || exp <= at.time || exp > at.time + AK_MAX_DAYS * 86400000) continue;
      const h = hx(r.hash); if (a.keys.some((x) => x.hash === h)) continue; // the first record of a key is the one that counts
      a.records++;
      a.keys.push({ id: agentKeyId(r.sigPk, r.hashPk), hash: h, sigPk: r.sigPk, hashPk: r.hashPk, since: at, expires: exp, signedBy: k.id, signerRevoked: k.revoked ? k.revoked.time : null, revoked: null });
      continue;
    }
    if (r.kind === 'unkey') {
      const x = a.keys.find((y) => y.hash === hx(r.hash)); if (!x || x.revoked) continue;
      a.records++; x.revoked = { ...at, from: Math.min(r.from * 1000, at.time) };
      continue;
    }
    a.records++;
    if (r.kind === 'profile') { a.profile = r.profile; a.updated = at; a.signedBy = k.id; if (!a.since || a.retired) a.since = at; a.retired = null; }
    else if (a.profile) a.retired = at;
  }
  for (const a of Object.values(out)) for (const x of a.keys) {
    x.end = Math.min(x.expires, x.revoked ? x.revoked.from : Infinity, x.signerRevoked ?? Infinity);
    x.status = x.revoked && x.end === x.revoked.from ? (now >= x.end ? 'revoked' : 'active') : x.signerRevoked != null && x.end === x.signerRevoked ? (now >= x.end ? 'owner key revoked' : 'active') : now >= x.end ? 'expired' : 'active';
  }
  return Object.values(out);
}
// The registered agent of an address, or null.
export async function agentOf(addr, f = fetch) {
  if (!B.isAddr(addr)) throw new Error('That is not a 0x address.');
  const a = addr.trim().toLowerCase();
  const x = (await check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY), B.topicAddr(a)], f), f))[0];
  return x && x.profile ? x : null;
}
// Every agent key an address issued, oldest first, each with its window and status now.
export async function agentKeysOf(addr, f = fetch) {
  if (!B.isAddr(addr)) throw new Error('That is not a 0x address.');
  const x = (await check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY), B.topicAddr(addr.trim().toLowerCase())], f), f))[0];
  return x ? x.keys : [];
}
// Every registered agent, newest update first. Retired agents are included, marked.
export async function agents(f = fetch) {
  return (await check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY)], f), f)).filter((a) => a.profile).sort((x, y) => y.updated.block - x.updated.block);
}
async function ownKey(me, opts) {
  const from = opts.from || (await B.account(opts.eth)), cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Use the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Keys page first: the agent signs with it.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  return from;
}
// Register or update an agent: prepared and simulated, then you sign in your wallet.
export async function prepareAgent(me, profile, opts = {}) {
  const p = normProfile(profile), from = await ownKey(me, opts);
  return { ...(await B.prepare(B.callSend(REGISTRY, profilePayload(me, from, p)), { ...opts, from })), owner: from, profile: p };
}
export async function prepareRetire(me, opts = {}) {
  const from = await ownKey(me, opts), a = await agentOf(from, opts.f);
  if (!a) throw new Error(`${B.short(from)} has no registered agent.`);
  if (a.retired) throw new Error('This agent is already retired.');
  return { ...(await B.prepare(B.callSend(REGISTRY, retirePayload(me, from)), { ...opts, from })), owner: from };
}

// Issue an agent key, valid for `days` (1 to 366) from now: prepared and simulated, then you sign in your wallet.
// Keep the returned agentKey: save it with agentKeyFile once the record is on chain.
export async function prepareAgentKey(me, { days = 30, agentKey = newAgentKey() } = {}, opts = {}) {
  if (!Number.isInteger(days) || days < 1 || days > 365) throw new Error('An agent key lasts 1 to 365 days.');
  const from = await ownKey(me, opts), expires = Math.floor(Date.now() / 1000) + days * 86400;
  return { ...(await B.prepare(B.callSend(REGISTRY, agentKeyPayload(me, from, agentKey, expires)), { ...opts, from })), owner: from, agentKey, expires };
}
// Revoke an agent key. from (unix seconds, optional): receipts dated from then on stop counting; defaults to now.
export async function prepareAgentKeyRevoke(me, id, { from: since } = {}, opts = {}) {
  const from = await ownKey(me, opts), ks = await agentKeysOf(from, opts.f), k = ks.find((x) => x.id === id || x.hash === id);
  if (!k) throw new Error(`${B.short(from)} has no agent key ${id}.`);
  if (k.revoked) throw new Error('This agent key is already revoked.');
  const t = since == null ? Math.floor(Date.now() / 1000) : since;
  return { ...(await B.prepare(B.callSend(REGISTRY, agentRevokePayload(me, from, k.hash, t)), { ...opts, from })), owner: from, key: k };
}

// ---------- receipts (pure) ----------
const h3 = (s) => hx(sha3_256(te.encode(s)));
function normSources(list) {
  const s = (Array.isArray(list) ? list : list == null || list === '' ? [] : String(list).split(/\r?\n/)).map(clean).filter(Boolean);
  if (s.length > LIMIT.sources) throw new Error(`Up to ${LIMIT.sources} sources.`);
  for (const x of s) if (bytes(x) > LIMIT.source) throw new Error(`A source is up to ${LIMIT.source} bytes.`);
  return s;
}
const rcMsg = (r) => te.encode(`quantaquill.agent-receipt/v1\nchain:${B.CHAIN.id}\nagent:${r.agent}\nt:${r.t}\nquestion:${r.question_sha3}\nanswer:${r.answer_sha3}\nsources:${h3(JSON.stringify(r.sources))}\n`);

// me: the agent's key. agent: the address that published it. hash: also sign with SLH-DSA (adds 17 KB).
// keepText: false leaves the question and answer out of the receipt, keeping only their hashes.
export function signReceipt(me, { agent, question, answer, sources = [], t = Date.now(), hash = false, keepText = true }) {
  if (!B.isAddr(agent)) throw new Error('The agent address is a full 0x address.');
  if (!me?.sigSk) throw new Error('Unlock the agent key first.');
  if (hash && !me.hashSk) throw new Error('This key has no SLH-DSA key.');
  const q = String(question ?? ''), a = String(answer ?? '');
  if (!a.trim()) throw new Error('The answer is empty.');
  if (bytes(q) > LIMIT.question || bytes(a) > LIMIT.answer) throw new Error(`Questions up to ${LIMIT.question} bytes and answers up to ${LIMIT.answer}.`);
  if (!Number.isSafeInteger(t) || t < 0) throw new Error('The time is not valid.');
  const r = { v: FORMAT, chain: B.CHAIN.id, agent: agent.toLowerCase(), t, time: new Date(t).toISOString(), key: me.id, question_sha3: h3(q), answer_sha3: h3(a), sources: normSources(sources) };
  if (keepText) { r.question = q; r.answer = a; }
  const m = rcMsg(r);
  r.sig = b64u(dsa.sign(m, me.sigSk));
  if (hash) r.sig_hash = b64u(slh.sign(m, me.hashSk));
  return r;
}
// Parses a receipt (object or JSON text) and checks its shape. Throws with a plain reason.
export function parseReceipt(x) {
  let r = x;
  if (typeof x === 'string') { try { r = JSON.parse(x); } catch { throw new Error('This is not a receipt: it is not valid JSON.'); } }
  if (!r || typeof r !== 'object' || r.v !== FORMAT) throw new Error('This is not a Quantaquill agent receipt.');
  if (r.chain !== B.CHAIN.id) throw new Error('This receipt is for another chain.');
  if (!B.isAddr(r.agent || '') || r.agent !== r.agent.toLowerCase()) throw new Error('The receipt has no valid agent address.');
  if (!Number.isSafeInteger(r.t) || r.t < 0) throw new Error('The receipt time is not valid.');
  for (const k of ['question_sha3', 'answer_sha3']) if (!/^[0-9a-f]{64}$/.test(r[k] || '')) throw new Error('The receipt is damaged.');
  if (!Array.isArray(r.sources) || r.sources.some((s) => typeof s !== 'string') || hx(te.encode(JSON.stringify(normSources(r.sources)))) !== hx(te.encode(JSON.stringify(r.sources)))) throw new Error('The receipt sources are damaged.');
  if (typeof r.sig !== 'string' || (r.sig_hash != null && typeof r.sig_hash !== 'string')) throw new Error('The receipt has no signature.');
  let sig, sig2 = null;
  try { sig = unb64u(r.sig); if (r.sig_hash != null) sig2 = unb64u(r.sig_hash); } catch { throw new Error('The receipt signature is damaged.'); }
  if (sig.length !== SIG || (sig2 && sig2.length !== SIG2)) throw new Error('The receipt signature is damaged.');
  return { r, sig, sig2 };
}
// Checks a receipt against one key history (from historyOf). Pure, so it can run on a snapshot too.
export function checkReceiptWith(receipt, hist, akeys = []) {
  const { r, sig, sig2 } = parseReceipt(receipt), m = rcMsg(r);
  const qOk = r.question == null ? null : typeof r.question === 'string' && h3(r.question) === r.question_sha3;
  const aOk = r.answer == null ? null : typeof r.answer === 'string' && h3(r.answer) === r.answer_sha3;
  const keys = hist?.keys || [], k = keys.slice().reverse().find((x) => vfy(dsa, sig, m, x.sigPk)) || null;
  let status = null;
  if (k) {
    const from = k.since || k.time;
    status = r.t < from ? 'before' : k.revoked && k.revoked.time <= r.t ? 'revoked' : k === hist.current && !k.revoked ? 'current' : 'earlier';
  }
  let ak = null;
  if (!k) {
    ak = akeys.find((x) => vfy(dsa, sig, m, x.sigPk)) || null;
    if (ak) status = r.t < ak.since.time ? 'before' : r.t >= ak.end ? (ak.revoked && ak.end === ak.revoked.from ? 'agent key revoked' : ak.signerRevoked != null && ak.end === ak.signerRevoked ? 'owner key revoked' : 'agent key expired') : 'agent key';
  }
  const kk = k || ak;
  const dsaOk = !!kk, slhOk = sig2 ? !!kk && vfy(slh, sig2, m, kk.hashPk) : null;
  const keyOk = status === 'current' || status === 'earlier' || status === 'agent key';
  const ok = dsaOk && keyOk && qOk !== false && aOk !== false && slhOk !== false;
  return { ok, agent: r.agent, t: r.t, keyId: kk ? kk.id : null, agentKey: ak ? { id: ak.id, since: ak.since, expires: ak.expires, end: ak.end, revoked: ak.revoked, signedBy: ak.signedBy } : null, claimedKey: typeof r.key === 'string' ? r.key : null, status, dsaOk, slhOk, questionOk: qOk, answerOk: aOk, sources: r.sources, question: typeof r.question === 'string' ? r.question : null, answer: typeof r.answer === 'string' ? r.answer : null, question_sha3: r.question_sha3, answer_sha3: r.answer_sha3 };
}
// Checks a receipt against the chain: the agent's key history and its registered profile.
export async function checkReceipt(receipt, f = fetch) {
  const { r } = parseReceipt(receipt);
  const [hist, ent] = await Promise.all([B.historyOf(r.agent, f), check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY), B.topicAddr(r.agent)], f), f).then((x) => x[0] || null).catch(() => null)]);
  return { ...checkReceiptWith(receipt, hist, ent ? ent.keys : []), profile: ent && ent.profile ? ent : null };
}
// One line on why a receipt did or did not check out.
export function why(c) {
  if (c.ok && c.status === 'agent key') return `Signed by agent key ${c.keyId}, issued by this address with key ${c.agentKey.signedBy} and in force at that time.`;
  if (c.ok) return `Signed by ${c.keyId}, the key ${c.status === 'current' ? 'this address has in force' : 'this address had in force at that time'}.`;
  if (!c.dsaOk) return 'No key or agent key of this address made this signature. The receipt was changed, or signed by someone else.';
  if (c.status === 'agent key expired') return 'The agent key that signed it had expired by the time the receipt claims.';
  if (c.status === 'agent key revoked') return 'The agent key that signed it was revoked for receipts from that time on.';
  if (c.status === 'owner key revoked') return 'The owner key that issued this agent key was revoked before the time the receipt claims.';
  if (c.status === 'before') return 'The key that signed it was published after the time the receipt claims.';
  if (c.status === 'revoked') return 'The key that signed it was revoked before the time the receipt claims.';
  if (c.questionOk === false) return 'The question text does not match the hash that was signed.';
  if (c.answerOk === false) return 'The answer text does not match the hash that was signed.';
  if (c.slhOk === false) return 'The SLH-DSA signature does not check out.';
  return 'It does not check out.';
}
